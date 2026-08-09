#!/usr/bin/env python3
"""Authentication, unattended.

A run stalls on login. Passwords are in env vars, the second factor is a code
someone has to read off a phone, and sessions expire halfway through a matrix
walk — so an agent either asks a human every twenty minutes or tests nothing
behind the login. This makes the whole thing declarative instead: the login
flow is written once in identities.yaml and replayed on demand.

    authn.py status                  # every identity: password, token, session
    authn.py login user_a            # run the recipe, store the token, verify
    authn.py login --all
    authn.py ensure user_a           # verify first, log in only if it failed
    authn.py verify user_a           # who does the server think I am
    authn.py totp user_a             # current code, generated locally

Recipe, under an identity's `login:` key in identities.yaml:

    login:
      email: "a+bb@you.dev"
      password_env: BB_PASS_USER_A       # or .secrets/user_a.pass
      totp_secret_file: .secrets/user_a.totp    # optional second factor
      method: json                       # json | form | browser
      url: "https://app.example.com/api/login"
      fields: {email: "{email}", password: "{password}", totp_code: "{totp}"}
      token_path: "data.access_token"    # dotted path into the JSON response
      # token_from: "cookie:session"     # ...or lift it from a Set-Cookie
      token_header: "Authorization: Bearer {token}"   # how req.py sends it
      # token_cookie: "token"            # ...or as a cookie instead
      verify: "https://app.example.com/api/users/me"
      verify_expect: "a+bb@you.dev"      # must appear in the verify response

TOTP seeds are the seeds of accounts you own, sitting next to their passwords.
Generating a code locally at the instant of the request is the same act as
opening your own authenticator app — it is not a bypass of anything, and it is
the difference between a four-hour unattended run and a four-minute one.

`method: browser` hands off to browser.py for flows that cannot be replayed
with curl — SSO redirect chains, JS-computed nonces, a login screen behind a
CAPTCHA. That path logs in once in a visible browser, you clear the gate by
hand, and the session it captures is reused for the rest of the run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml  # noqa: E402

from net import Guard, ScopeError  # noqa: E402
from req import one_request  # noqa: E402


# ---------------------------------------------------------------- TOTP

def _b32(seed: str) -> bytes:
    seed = seed.strip()
    if seed.startswith("otpauth://"):
        q = urllib.parse.urlparse(seed).query
        seed = urllib.parse.parse_qs(q).get("secret", [""])[0]
    seed = re.sub(r"[^A-Za-z2-7]", "", seed).upper()
    return base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)


def totp(seed: str, digits: int = 6, period: int = 30) -> str:
    """RFC 6238. No dependencies, so it works wherever python does."""
    mac = hmac.new(_b32(seed), struct.pack(">Q", int(time.time() // period)),
                   hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


# ------------------------------------------------------------- recipes

def recipes(g: Guard) -> dict[str, dict]:
    p = g.root / "identities.yaml"
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text()) or {}
    return {e["id"]: (e.get("login") or {}) for e in (data.get("identities") or [])
            if e.get("id")}


def password(g: Guard, ident: str, r: dict) -> str:
    """Same two sources, same order, as Identity.password in engagement.py."""
    for i in g.eng.identities:
        if i.id == ident and i.password:
            return i.password
    env = r.get("password_env") or f"BB_PASS_{ident.upper()}"
    raise SystemExit(
        f"no password for {ident}: set ${env}, or put it in .secrets/{ident}.pass\n"
        f"  (the file is chmod 600 and gitignored; env var wins if both exist)")


def code_for(g: Guard, ident: str, r: dict) -> str:
    for cand in (r.get("totp_secret_file"), f".secrets/{ident}.totp"):
        if not cand:
            continue
        p = (g.root / cand) if not str(cand).startswith("/") else Path(cand)
        if p.exists():
            return totp(p.read_text())
    return ""


def dig(obj, path: str):
    for part in path.split("."):
        if isinstance(obj, list):
            try:
                obj = obj[int(part)]
                continue
            except (ValueError, IndexError):
                return None
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def extract(r: dict, code: str, headers: str, body: str) -> str:
    src = r.get("token_from", "")
    if src.startswith("cookie:"):
        name = src.split(":", 1)[1]
        m = re.search(rf"[Ss]et-[Cc]ookie:\s*{re.escape(name)}=([^;\r\n]+)", headers)
        return m.group(1) if m else ""
    if src.startswith("header:"):
        name = src.split(":", 1)[1]
        m = re.search(rf"(?im)^{re.escape(name)}:\s*(.+)$", headers)
        return m.group(1).strip() if m else ""
    if src.startswith("regex:"):
        m = re.search(src.split(":", 1)[1], body)
        return (m.group(1) if m.groups() else m.group(0)) if m else ""
    try:
        j = json.loads(body)
    except ValueError:
        return ""
    for path in ([r["token_path"]] if r.get("token_path") else
                 ["access_token", "token", "jwt", "data.token", "data.access_token",
                  "session.token", "result.token"]):
        v = dig(j, path)
        if isinstance(v, str) and v:
            return v
    return ""


# ------------------------------------------------------------ actions

def do_login(g: Guard, ident: str, r: dict, quiet: bool = False) -> bool:
    if not r.get("url") and r.get("method") != "browser":
        print(f"✗ {ident}: no login.url in identities.yaml — nothing to replay.\n"
              f"  add a recipe (see the header of authn.py), or use "
              f"method: browser for a flow curl cannot do")
        return False

    if r.get("method") == "browser":
        print(f"[{ident}] handing off to browser.py (interactive login)")
        rc = subprocess.call([sys.executable, str(Path(__file__).parent / "browser.py"),
                              "--engagement", str(g.root), "login", ident])
        return rc == 0

    # A fresh jar per login: a stale cookie next to a fresh token is the most
    # common cause of an access-control finding that evaporates on re-test.
    g.jar(ident).unlink(missing_ok=True)
    g.jar(ident).touch()

    fill = {"email": r.get("email", ""), "username": r.get("email", ""),
            "password": password(g, ident, r), "totp": code_for(g, ident, r),
            "tenant": r.get("tenant", "")}
    fields = {k: re.sub(r"\{(\w+)\}", lambda m: fill.get(m.group(1), m.group(0)), str(v))
              for k, v in (r.get("fields") or {}).items()}
    fields = {k: v for k, v in fields.items() if v != ""}
    if fill["totp"] and not quiet:
        print(f"[{ident}] second factor generated locally, {30 - int(time.time()) % 30}s "
              f"left in the window")

    method = (r.get("method") or "json").lower()
    if method == "form":
        args = ["-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded"]
        for k, v in fields.items():
            args += ["--data-urlencode", f"{k}={v}"]
    else:
        args = ["-X", "POST", "-H", "Content-Type: application/json",
                "-d", json.dumps(fields)]
    for extra in (r.get("headers") or []):
        args += ["-H", extra]

    try:
        code, headers, body, _ = one_request(g, ident, args, r["url"])
    except ScopeError as ex:
        print(f"✗ {ex}")
        return False

    token = extract(r, code, headers, body)
    jar_has_session = "\t" in g.jar(ident).read_text()

    if not token and not jar_has_session:
        print(f"✗ {ident}: login returned {code} and no token or cookie.\n"
              f"  response: {body[:300]}")
        return False

    if token:
        tf = g.token_file(ident)
        tf.write_text(token)
        tf.chmod(0o600)
        print(f"[{ident}] token stored ({len(token)} chars) from {code} response")
    else:
        print(f"[{ident}] session cookie stored in .jars/{ident}.jar ({code})")

    g.note(f"logged in `{ident}` ({method}, {code})")
    return do_verify(g, ident, r) if r.get("verify") else True


def do_verify(g: Guard, ident: str, r: dict) -> bool:
    url = r.get("verify")
    if not url:
        print(f"  {ident}: no login.verify url — cannot confirm who the server "
              f"thinks this session is")
        return True
    try:
        code, _, body, _ = one_request(g, ident, [], url)
    except ScopeError as ex:
        print(f"✗ {ex}")
        return False

    want = r.get("verify_expect") or r.get("email") or ""
    ok = code.startswith("2") and (want in body if want else True)
    print(f"  {ident}: verify {url.split('/', 3)[-1]} → {code} "
          f"{'✓' if ok else '✗ (expected ' + repr(want) + ' in the body)'}")
    if ok:
        # Surface the fields that decide whether the matrix is even valid.
        try:
            j = json.loads(body)
            flat = j if isinstance(j, dict) else {}
            for k in ("id", "uuid", "email", "login", "role", "roles", "tenant",
                      "tenant_id", "org", "organization_id", "personal_tenant_id",
                      "mfa_status", "enabled"):
                if k in flat:
                    print(f"      {k:20} = {flat[k]!r}")
        except ValueError:
            print(f"      {body[:160]}")
    return ok


def do_ensure(g: Guard, ident: str, r: dict) -> bool:
    """Cheapest path to a working session. What the agent calls before a batch."""
    if (g.token_file(ident).exists() or "\t" in _jar_text(g, ident)) and do_verify(g, ident, r):
        return True
    return do_login(g, ident, r, quiet=True)


def _jar_text(g: Guard, ident: str) -> str:
    p = g.jar(ident)
    return p.read_text() if p.exists() else ""


def do_status(g: Guard) -> int:
    rs = recipes(g)
    if not rs:
        print("  no identities. bbhunt creds <engagement> --add user_a")
        return 1
    sources = {i.id: i.secret_source for i in g.eng.identities}
    print(f"  {'identity':14} {'password':10} {'2fa':6} {'session':10} recipe")
    for ident, r in rs.items():
        pw = sources.get(ident, "—")
        tf = "seed" if code_for(g, ident, r) else "—"
        sess = "token" if g.token_file(ident).exists() else (
            "cookie" if "\t" in _jar_text(g, ident) else "—")
        rec = r.get("method", "json") + (" ✓" if r.get("url") or
                                         r.get("method") == "browser" else " (none)")
        print(f"  {ident:14} {pw:10} {tf:6} {sess:10} {rec}")
    print("\n  bbhunt login <engagement> --all   to establish every session")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement")
    ap.add_argument("action", choices=["status", "login", "ensure", "verify", "totp"])
    ap.add_argument("identity", nargs="?")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()

    g = Guard.load(a.engagement)
    rs = recipes(g)

    if a.action == "status":
        return do_status(g)

    targets = list(rs) if a.all else ([a.identity] if a.identity else [])
    if not targets:
        ap.error("give an identity, or --all")

    rc = 0
    for ident in targets:
        if ident not in rs:
            print(f"✗ no identity '{ident}' in identities.yaml (have: "
                  f"{', '.join(rs) or 'none'})")
            rc = 1
            continue
        r = rs[ident]
        if a.action == "totp":
            c = code_for(g, ident, r)
            print(c or f"✗ no TOTP seed for {ident} "
                       f"(put the base32 seed in .secrets/{ident}.totp)")
            rc |= 0 if c else 1
        else:
            fn = {"login": do_login, "ensure": do_ensure, "verify": do_verify}[a.action]
            rc |= 0 if fn(g, ident, r) else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
