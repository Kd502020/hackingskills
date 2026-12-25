#!/usr/bin/env python3
"""A real browser, on a leash.

curl cannot see a single-page app. The SPA knows the actual API routes — the
ones with the real parameter names — and it computes nonces, CSRF tokens, and
signed headers in JavaScript that no amount of guessing reproduces. Without a
browser, an agent tests the endpoints it can imagine; with one, it tests the
endpoints the application actually calls.

    browser.py routes /app /settings /billing     # walk the SPA, record its API calls
    browser.py login user_a                       # establish a session, export it
    browser.py dialog "https://host/?q=<payload>" # did the payload actually execute
    browser.py shot https://host/page             # screenshot for evidence
    browser.py open https://host/page             # visible browser, stays open

Every request the browser makes passes the same scope gate as every request
req.py makes — enforced inside the browser via CDP request interception, so a
third-party script cannot pull the session off-scope. Out-of-scope requests are
failed, counted, and reported. The engagement's identifying header goes on
every request, and the engagement's rate limit still applies.

Each identity gets a persistent browser profile under .browser/<identity>/, so
a login survives between runs. That matters for any flow that cannot be
replayed headlessly — SSO, a device-confirmation step, a CAPTCHA on the login
form. Those are cleared once, by a human, in a visible window; afterwards the
profile and the exported cookie jar carry the session and the run continues
unattended. Nothing here defeats an anti-automation control: the operator
satisfies it themselves, in their own browser, for their own account.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import websocket  # noqa: E402  (pip install websocket-client)

from net import Guard, ScopeError  # noqa: E402

STATIC = re.compile(r"\.(png|jpe?g|gif|svg|webp|woff2?|ttf|eot|ico|css|map)(\?|$)", re.I)


def find_chrome() -> str:
    """Locate a usable Chromium, in order of how predictable it is.

    Ordering matters: package-manager shims are checked last because a broken
    one (a wrapper script pointing at an app that is no longer installed) is
    executable, passes every static check, and then fails at launch.
    """
    def playwright() -> list[str]:
        pat = ["~/Library/Caches/ms-playwright/chromium-*/chrome-mac*/*.app/Contents/MacOS/*",
               "~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome"]
        found = []
        for p in pat:
            for hit in glob.glob(os.path.expanduser(p)):
                m = re.search(r"chromium-(\d+)", hit)
                if m and Path(hit).is_file():
                    found.append((int(m.group(1)), hit))
        return [h for _, h in sorted(found, reverse=True)]

    cands = ([os.environ.get("BBHUNT_CHROME", "")]
             + ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
             + playwright()
             + ["/Applications/Chromium.app/Contents/MacOS/Chromium",
                shutil.which("google-chrome") or "", shutil.which("chromium") or ""])
    for p in cands:
        if p and Path(p).is_file() and os.access(p, os.X_OK):
            return p
    sys.exit("no Chromium found. install one:\n"
             "  python3 -m playwright install chromium\n"
             "  (or point $BBHUNT_CHROME at a browser binary)")


class CDP:
    """Minimal Chrome DevTools Protocol client: launch, call, observe, gate."""

    def __init__(self, guard: Guard, identity: str = "anon", headless: bool = True,
                 port: int = 9333):
        self.g = guard
        self.identity = identity
        self.port = port
        self.blocked: list[str] = []
        self.rendered: list[str] = []
        self.requests: list[dict] = []
        self.dialogs: list[dict] = []
        self.console: list[str] = []
        self._id = 0
        self._replies: dict[int, dict] = {}
        self._lock = threading.Lock()
        self._alive = True

        profile = guard.root / ".browser" / identity
        profile.mkdir(parents=True, exist_ok=True)
        argv = [find_chrome(),
                f"--user-agent={guard.user_agent}",
                f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
                "--no-first-run", "--no-default-browser-check", "--disable-gpu",
                "--use-mock-keychain", "--password-store=basic",
                "--remote-allow-origins=*", "about:blank"]
        if headless:
            argv.insert(1, "--headless=new")
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)

        ws_url = self._page_target()
        self.ws = websocket.create_connection(ws_url, timeout=60,
                                              suppress_origin=True)
        threading.Thread(target=self._reader, daemon=True).start()

        self.call("Page.enable")
        self.call("Runtime.enable")
        self.call("Network.enable")
        self.call("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})

    # -- plumbing ------------------------------------------------------

    def _page_target(self) -> str:
        for _ in range(80):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json") as r:
                    for t in json.load(r):
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                            return t["webSocketDebuggerUrl"]
            except Exception:
                pass
            time.sleep(0.25)
        sys.exit("chrome devtools did not come up")

    def call(self, method: str, params: dict | None = None, timeout: float = 45) -> dict:
        with self._lock:
            self._id += 1
            mid = self._id
            self.ws.send(json.dumps({"id": mid, "method": method,
                                     "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            if mid in self._replies:
                msg = self._replies.pop(mid)
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error'].get('message')}")
                return msg.get("result", {})
            time.sleep(0.01)
        raise TimeoutError(method)

    def _send_raw(self, payload: dict) -> None:
        with self._lock:
            self._id += 1
            payload["id"] = self._id
            try:
                self.ws.send(json.dumps(payload))
            except Exception:
                self._alive = False

    def _reader(self) -> None:
        while self._alive:
            try:
                msg = json.loads(self.ws.recv())
            except Exception:
                self._alive = False
                return
            if "id" in msg:
                self._replies[msg["id"]] = msg
                continue
            self._event(msg.get("method", ""), msg.get("params", {}))

    # -- events --------------------------------------------------------

    def _event(self, method: str, p: dict) -> None:
        if method == "Fetch.requestPaused":
            self._intercept(p)
        elif method == "Network.requestWillBeSent":
            # Recorded here rather than from Fetch: the interception id is a
            # different namespace from the network request id, so only this one
            # can be joined to the response.
            req = p.get("request", {})
            url = req.get("url", "")
            if not STATIC.search(url) and self.g.allows(url):
                self.requests.append({"id": p.get("requestId"),
                                      "method": req.get("method"), "url": url,
                                      "post": (req.get("postData") or "")[:400]})
        elif method == "Network.responseReceived":
            r = p.get("response", {})
            for rec in reversed(self.requests):
                if rec.get("id") == p.get("requestId"):
                    rec["status"] = r.get("status")
                    rec["mime"] = r.get("mimeType")
                    break
        elif method == "Page.javascriptDialogOpening":
            self.dialogs.append({"type": p.get("type"), "message": p.get("message"),
                                 "url": p.get("url")})
            self._send_raw({"method": "Page.handleJavaScriptDialog",
                            "params": {"accept": True}})
        elif method == "Runtime.consoleAPICalled":
            bits = [a.get("value", a.get("description", "")) for a in p.get("args", [])]
            self.console.append(f"{p.get('type')}: " + " ".join(str(b) for b in bits)[:300])

    def _render_ok(self, url: str) -> bool:
        """Hosts the browser may load so the application renders.

        The scope gate governs where *test traffic* goes. A single-page app
        whose own bundle lives on a CDN, and whose login is behind a captcha
        served by a third party, does not render at all under a strict gate —
        and an app that will not render cannot be tested at all.

        These hosts are listed explicitly in scope.yaml under
        `rules_of_engagement.browser_render_hosts`. They are never handed to
        req.py, the matrix, or the scanners; nothing here widens `in_scope`;
        and the engagement's identifying header is deliberately NOT sent to
        them, because they are not the party being tested.
        """
        hosts = self.g.eng.roe.get("browser_render_hosts") or []
        if not hosts:
            return False
        h = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        return any(h == p or h.endswith("." + p)
                   for p in (str(x).lower().lstrip(".").rstrip(".") for x in hosts))

    def _intercept(self, p: dict) -> None:
        """The scope gate, inside the browser. Nothing else decides this."""
        rid, req = p["requestId"], p.get("request", {})
        url = req.get("url", "")
        if url.startswith(("data:", "blob:", "about:", "chrome")):
            self._send_raw({"method": "Fetch.continueRequest", "params": {"requestId": rid}})
            return
        if not self.g.allows(url):
            if self._render_ok(url):
                # Passed through unmodified: no identifying header, no trace as
                # test traffic. It is the app loading itself, not us probing.
                self.rendered.append(url)
                self._send_raw({"method": "Fetch.continueRequest",
                                "params": {"requestId": rid}})
                return
            self.blocked.append(url)
            self._send_raw({"method": "Fetch.failRequest",
                            "params": {"requestId": rid, "errorReason": "BlockedByClient"}})
            return

        if not STATIC.search(url):
            self.g.throttle()
            self.g.trace({"identity": self.identity, "url": url, "via": "browser",
                          "method": req.get("method")})

        headers = {k: v for k, v in req.get("headers", {}).items()
                   if k.lower() not in ("user-agent", "x-bug-bounty")}
        headers.update(self.g.headers())
        self._send_raw({"method": "Fetch.continueRequest",
                        "params": {"requestId": rid,
                                   "headers": [{"name": k, "value": v}
                                               for k, v in headers.items()]}})

    # -- actions -------------------------------------------------------

    def goto(self, url: str, settle: float = 3.0) -> None:
        self.g.gate(url)
        self.call("Page.navigate", {"url": url})
        time.sleep(settle)

    def js(self, expr: str):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                           "awaitPromise": True})
        return r.get("result", {}).get("value")

    def screenshot(self, path: Path) -> Path:
        data = self.call("Page.captureScreenshot", {"format": "png"})["data"]
        import base64
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(data))
        return path

    def cookies(self) -> list[dict]:
        return self.call("Network.getAllCookies").get("cookies", [])

    def _cookie_in_scope(self, domain: str) -> bool:
        """Would this cookie be sent to a host we are authorized to test?

        Checking the cookie's own domain against the scope is wrong when the
        scope is exact-host: a session set on `.example.com` is sent to
        `www.example.com`, so gating on `example.com` throws away the only
        cookie that matters and exports an unauthenticated jar. The cookie is
        kept when it covers at least one in-scope host; every request made
        with it is still gated individually by req.py.
        """
        d = (domain or "").lstrip(".").lower().rstrip(".")
        if not d:
            return False
        if self.g.allows(d):
            return True
        return any(h == d or h.endswith("." + d)
                   for h in (str(x).lower().lstrip("*.").rstrip(".")
                             for x in self.g.eng.in_scope))

    def export_jar(self) -> int:
        """Write the browser's cookies as a Netscape jar so req.py inherits them."""
        lines = ["# Netscape HTTP Cookie File", "# written by bbhunt browser.py"]
        n = 0
        for c in self.cookies():
            if not self._cookie_in_scope(c.get("domain", "")):
                continue
            lines.append("\t".join([
                ("#HttpOnly_" if c.get("httpOnly") else "") + c["domain"],
                "TRUE" if c["domain"].startswith(".") else "FALSE",
                c.get("path", "/"), "TRUE" if c.get("secure") else "FALSE",
                str(int(c.get("expires") or 0)) if (c.get("expires") or 0) > 0 else "0",
                c["name"], c["value"]]))
            n += 1
        jar = self.g.jar(self.identity)
        jar.write_text("\n".join(lines) + "\n")
        jar.chmod(0o600)
        return n

    def storage_tokens(self) -> dict[str, str]:
        """Bearer tokens usually live in localStorage, not in a cookie."""
        raw = self.js("JSON.stringify(Object.fromEntries(Object.entries(localStorage)))")
        try:
            store = json.loads(raw or "{}")
        except ValueError:
            return {}
        return {k: v for k, v in store.items()
                if isinstance(v, str) and len(v) > 20
                and re.search(r"token|jwt|auth|session|bearer|access", k, re.I)}

    def close(self) -> None:
        self._alive = False
        try:
            self.ws.close()
        except Exception:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


# ------------------------------------------------------------ commands

def cmd_routes(g: Guard, a) -> int:
    """Walk the app and write down every API call it makes. Recon, not testing."""
    base = a.base or (g.eng.targets[0] if g.eng.targets else "")
    if not base:
        sys.exit("no target in scope.yaml and no --base given")
    b = CDP(g, a.identity, headless=not a.headed)
    try:
        for page in (a.pages or ["/"]):
            url = page if "://" in page else base.rstrip("/") + "/" + page.lstrip("/")
            print(f"  ▸ {url}")
            try:
                b.goto(url, settle=a.settle)
            except ScopeError as ex:
                print(f"    {ex}")
                continue
            # Give SPA routers a nudge: many only fetch on interaction.
            b.js("window.scrollTo(0, document.body.scrollHeight)")
            time.sleep(1.0)

        docs = [r for r in b.requests if "html" in (r.get("mime") or "")]
        api = [r for r in b.requests
               if not STATIC.search(r["url"]) and "html" not in (r.get("mime") or "")]
        out = g.root / "raw" / "browser-routes.jsonl"
        out.parent.mkdir(exist_ok=True)
        with out.open("a") as f:
            for r in api:
                f.write(json.dumps(r) + "\n")

        seen, shapes = set(), []
        for r in api:
            path = re.sub(r"/\d+|/[0-9a-f]{8,}(?:-[0-9a-f]{4,}){0,4}", "/{id}",
                          r["url"].split("?")[0])
            key = f"{r['method']} {path}"
            if key not in seen:
                seen.add(key)
                shapes.append((key, r.get("status"), "?" in r["url"]))

        print(f"\n  {len(docs)} document(s), {len(api)} API calls, {len(shapes)} "
              f"distinct routes → raw/browser-routes.jsonl")
        for key, status, params in sorted(shapes):
            print(f"    {status or '   '}  {key}{'  (+params)' if params else ''}")
        if docs and not api:
            print("    (no XHR/fetch at all — either a server-rendered app, or the "
                  "routes need an interaction. Try more pages, or --settle 8.)")
        if b.rendered:
            print(f"\n  {len(b.rendered)} render-only passthroughs (not test traffic): "
                  f"{', '.join(sorted({u.split('/')[2] for u in b.rendered})[:8])}")
        if b.blocked:
            print(f"\n  {len(b.blocked)} out-of-scope requests blocked in-browser: "
                  f"{', '.join(sorted({u.split('/')[2] for u in b.blocked})[:8])}")
        if b.console:
            print(f"\n  console (may name unlinked routes or flags):")
            for ln in b.console[:8]:
                print(f"    {ln}")
        g.note(f"browser route walk: {len(shapes)} routes from {len(a.pages or ['/'])} pages")
    finally:
        b.close()
    return 0


def cmd_login(g: Guard, a) -> int:
    """Log in through the real UI, then export the session for curl to use."""
    import yaml
    idata = yaml.safe_load((g.root / "identities.yaml").read_text()) or {}
    rec = next(({**e, **(e.get("login") or {})} for e in (idata.get("identities") or [])
                if e.get("id") == a.identity), None)
    if not rec:
        sys.exit(f"no identity '{a.identity}' in identities.yaml")

    import authn
    pw = authn.password(g, a.identity, rec)
    code = authn.code_for(g, a.identity, rec)
    url = rec.get("login_url") or rec.get("url") or (
        (g.eng.targets[0] if g.eng.targets else "").rstrip("/") + "/login")

    headed = a.headed or not a.headless
    b = CDP(g, a.identity, headless=not headed)
    try:
        b.goto(url, settle=3)
        # Fill whatever looks like a login form. Selectors from the recipe win.
        filled = b.js(f"""(() => {{
          const set = (el, v) => {{ if(!el) return 0;
            el.focus(); el.value = v;
            el.dispatchEvent(new Event('input',   {{bubbles:true}}));
            el.dispatchEvent(new Event('change',  {{bubbles:true}}));
            return 1; }};
          const q = s => s ? document.querySelector(s) : null;
          let n = 0;
          n += set(q({json.dumps(rec.get('selector_email') or '')}) ||
                   document.querySelector('input[type=email],input[name*=mail i],input[name=username],input[autocomplete=username]'),
                   {json.dumps(rec.get('email', ''))});
          n += set(q({json.dumps(rec.get('selector_password') or '')}) ||
                   document.querySelector('input[type=password]'), {json.dumps(pw)});
          return n; }})()""")
        print(f"  filled {filled} field(s) on {url}")

        if not a.manual:
            b.js("""(() => {
              const GO = /^(sign in|log in|login|continue|next|submit)$/i;
              const NEVER = /(reset|forgot|lost|delete|remove|revoke|deactivate|disable|another)/i;
              const b = [...document.querySelectorAll('button,input[type=submit]')]
                .find(x => !x.disabled && GO.test((x.textContent||x.value||'').trim())
                        && !NEVER.test((x.textContent||x.value||'').trim()));
              if (b) { b.click(); return 'clicked'; } return 'no button'; })()""")
            time.sleep(3)
            if code:
                b.js(f"""(() => {{
                  const el = document.querySelector('input[autocomplete=one-time-code],'
                    + 'input[name*=otp i],input[name*=totp i],input[name*=code i],'
                    + 'input[inputmode=numeric]');
                  if(!el) return 0; el.focus(); el.value = {json.dumps(code)};
                  el.dispatchEvent(new Event('input', {{bubbles:true}})); return 1; }})()""")
                b.js("""(() => { const b=[...document.querySelectorAll('button')]
                    .find(x=>!x.disabled && /^(verify|submit|continue|confirm|next)$/i
                    .test(x.textContent.trim())); if(b){b.click(); return 'clicked';} })()""")
                time.sleep(3)

    # Anything the automation could not clear — a CAPTCHA, an SSO redirect, a
    # device-confirmation prompt — is cleared here, by the operator, in a
    # window they can see. We do not solve it for them; we wait, then keep the
    # session so it is asked at most once.
        landed = b.js("location.href")
        if a.wait or (headed and "login" in str(landed).lower()):
            print(f"\n  still at {landed}")
            print("  finish the login in the browser window (any CAPTCHA, SSO, or")
            print("  device prompt is yours to clear), then press Enter here.")
            try:
                input("  > ")
            except EOFError:
                # Driven by an agent, so there is no stdin to press Enter on.
                # A captcha cleared by hand takes longer than a default 90s.
                secs = int(os.environ.get("BB_LOGIN_WAIT") or 90)
                print(f"  (no tty — waiting {secs}s for you to finish in the window)")
                for left in range(secs, 0, -15):
                    print(f"    {left}s remaining...", flush=True)
                    time.sleep(min(15, left))

        n = b.export_jar()
        toks = b.storage_tokens()
        print(f"  {n} cookies exported to .jars/{a.identity}.jar")
        if toks:
            key = next(iter(toks))
            tf = g.token_file(a.identity)
            tf.write_text(toks[key])
            tf.chmod(0o600)
            print(f"  token from localStorage[{key!r}] → .secrets/{a.identity}.token")
        shot = b.screenshot(g.root / "evidence" / f"login-{a.identity}.png")
        print(f"  landed on {b.js('location.href')}  (screenshot: "
              f"{shot.relative_to(g.root)})")
        g.note(f"browser login for `{a.identity}`, {n} cookies exported")
        return 0 if (n or toks) else 1
    finally:
        b.close()


def cmd_dialog(g: Guard, a) -> int:
    """Did the payload actually execute, or did it just appear in the response?

    A reflected string is not XSS. This navigates with a real DOM and reports
    whether a dialog opened — the smallest harmless proof of execution.
    """
    b = CDP(g, a.identity, headless=not a.headed)
    try:
        b.goto(a.url, settle=a.settle)
        shot = b.screenshot(g.root / "evidence" / f"dialog-{int(time.time())}.png")
        if b.dialogs:
            for d in b.dialogs:
                print(f"  ✓ {d['type']}({d['message']!r}) fired at {d['url']}")
            print(f"  screenshot: {shot.relative_to(g.root)}")
            print("  → execution confirmed in a real DOM. Still a candidate: "
                  "bb-verify rebuilds this from scratch.")
        else:
            print("  ✗ no dialog. The payload did not execute in this context.")
            if b.console:
                print("  console said:")
                for ln in b.console[:6]:
                    print(f"    {ln}")
        return 0 if b.dialogs else 1
    finally:
        b.close()


def cmd_shot(g: Guard, a) -> int:
    b = CDP(g, a.identity, headless=not a.headed)
    try:
        b.goto(a.url, settle=a.settle)
        p = b.screenshot(Path(a.out) if a.out else
                         g.root / "evidence" / f"shot-{int(time.time())}.png")
        print(f"  {p}")
        return 0
    finally:
        b.close()


def cmd_open(g: Guard, a) -> int:
    b = CDP(g, a.identity, headless=False)
    try:
        b.goto(a.url, settle=2)
        print("  browser open. Ctrl-C here to close it.")
        try:
            while True:
                time.sleep(5)
        except KeyboardInterrupt:
            print(f"\n  {b.export_jar()} cookies exported before closing")
        return 0
    finally:
        b.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement")
    ap.add_argument("--identity", default="anon")
    ap.add_argument("--headed", action="store_true", help="visible window")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to let JS run")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("routes", help="walk the SPA, record its API calls")
    r.add_argument("pages", nargs="*")
    r.add_argument("--base")
    r.set_defaults(fn=cmd_routes)

    lg = sub.add_parser("login", help="log in through the UI, export the session")
    lg.add_argument("identity_pos", metavar="identity", nargs="?")
    lg.add_argument("--manual", action="store_true", help="fill nothing, just open it")
    lg.add_argument("--wait", action="store_true", help="always pause for the operator")
    lg.set_defaults(fn=cmd_login)

    d = sub.add_parser("dialog", help="confirm a payload executes in a real DOM")
    d.add_argument("url")
    d.set_defaults(fn=cmd_dialog)

    s = sub.add_parser("shot", help="screenshot for evidence")
    s.add_argument("url")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_shot)

    o = sub.add_parser("open", help="visible browser, stays open")
    o.add_argument("url")
    o.set_defaults(fn=cmd_open)

    a = ap.parse_args()
    if getattr(a, "identity_pos", None):
        a.identity = a.identity_pos
    g = Guard.load(a.engagement)
    try:
        return a.fn(g, a)
    except ScopeError as ex:
        print(f"✗ {ex}", file=sys.stderr)
        return 66


if __name__ == "__main__":
    sys.exit(main())
