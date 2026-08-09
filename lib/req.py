#!/usr/bin/env python3
"""Scope-safe request helper. The only way the agent should touch a target.

    req.py <identity|anon> [our flags] [curl args...] <url>

Enforces, per request, without asking anyone:
  - the scope gate (scope_filter, default deny, out_of_scope beats in_scope)
  - the engagement rate limit, shared across every tool via one lock file
  - the identifying header and User-Agent from scope.yaml
  - one cookie jar per identity, never shared
  - the bearer/cookie token for that identity, if it has been captured
  - a trace line per request, and the full body kept on disk

Redirects are followed by us, not by curl, so every hop passes the gate. A
redirect that leaves scope stops the chain and says so instead of quietly
fetching a third party's host.

Flags (before or after the curl args, all optional):
  --engagement NAME   engagement to use (default: $BBHUNT_ENG or cwd)
  --follow            follow redirects, gating each hop (also accepts -L)
  --full              print the whole body (default: first 4000 chars)
  --body-only         print just the body, no status/header block
  --evidence NAME     also save request+response under evidence/NAME/
  --no-renew          do not re-authenticate and retry on a 401

Exit codes: 0 request made, 66 scope block, 67 auth could not be renewed.
"""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from net import Guard, ScopeError  # noqa: E402

BODY_CAP = 4000
SCOPE_BLOCK, AUTH_FAIL = 66, 67
OURS = {"--engagement", "--evidence"}          # flags that take a value
FLAGS = {"--follow", "--full", "--body-only", "--no-renew"}


def split_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    """Pull our flags out of a line that is otherwise curl's."""
    ours, rest, i = [], [], 0
    while i < len(argv):
        a = argv[i]
        if a in OURS:
            ours += [a, argv[i + 1] if i + 1 < len(argv) else ""]
            i += 2
        elif a in FLAGS:
            ours.append(a)
            i += 1
        elif a in ("-L", "--location"):
            ours.append("--follow")
            i += 1
        else:
            rest.append(a)
            i += 1
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--engagement")
    ap.add_argument("--evidence")
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--body-only", action="store_true")
    ap.add_argument("--no-renew", action="store_true")
    return ap.parse_args(ours), rest


def find_url(args: list[str]) -> str:
    for a in args:
        if a.startswith(("http://", "https://")):
            return a
    return ""


def auth_args(g: Guard, identity: str) -> list[str]:
    """How this identity presents itself, from identities.yaml."""
    token = g.token(identity)
    if not token or identity == "anon":
        return []
    import yaml
    ipath = g.root / "identities.yaml"
    recipe = {}
    if ipath.exists():
        data = yaml.safe_load(ipath.read_text()) or {}
        for ent in data.get("identities") or []:
            if ent.get("id") == identity:
                recipe = ent.get("login", {}) or {}
    if recipe.get("token_cookie"):
        return ["-H", f"Cookie: {recipe['token_cookie']}={token}"]
    tmpl = recipe.get("token_header") or "Authorization: Bearer {token}"
    return ["-H", tmpl.replace("{token}", token)]


def one_request(g: Guard, identity: str, curl_args: list[str], url: str):
    """A single gated, throttled, traced request. Returns (code, headers, body)."""
    g.gate(url)
    g.throttle()

    body_f = Path(tempfile.mkstemp()[1])
    head_f = Path(tempfile.mkstemp()[1])
    argv = ["curl", "-sS", "-o", str(body_f), "-D", str(head_f),
            "-w", "%{http_code}", "--max-time", "30", "--max-redirs", "0",
            "-b", str(g.jar(identity)), "-c", str(g.jar(identity))]
    for k, v in g.headers().items():
        argv += ["-H", f"{k}: {v}"]
    argv += auth_args(g, identity)
    argv += [a for a in curl_args if a != url] + [url]

    proc = subprocess.run(argv, capture_output=True, text=True)
    code = (proc.stdout or "000").strip()[-3:]
    headers = head_f.read_text(errors="replace")
    raw = body_f.read_bytes()
    body_f.unlink(missing_ok=True)
    head_f.unlink(missing_ok=True)

    keep = g.run_dir / "bodies"
    keep.mkdir(exist_ok=True)
    saved = keep / f"{hashlib.sha1(url.encode() + raw[:64]).hexdigest()[:12]}.txt"
    saved.write_bytes(raw)

    g.trace({"identity": identity, "url": url, "status": code, "len": len(raw),
             "curl": shlex.join(argv[argv.index("--max-redirs") + 2:]),
             "body": str(saved.relative_to(g.root))})
    if proc.stderr.strip():
        print(f"    curl: {proc.stderr.strip()[:200]}", file=sys.stderr)
    return code, headers, raw.decode("utf-8", "replace"), saved


def location_of(headers: str) -> str:
    for ln in headers.splitlines():
        if ln.lower().startswith("location:"):
            return ln.split(":", 1)[1].strip()
    return ""


def renew(g: Guard, identity: str) -> bool:
    """Re-run the login recipe for this identity. Autonomy, not a prompt."""
    print(f"    [{identity}] session looks stale — re-authenticating", file=sys.stderr)
    r = subprocess.run([sys.executable, str(Path(__file__).parent / "authn.py"),
                        "--engagement", str(g.root), "login", identity],
                       capture_output=True, text=True)
    sys.stderr.write("".join(f"    {ln}\n" for ln in r.stdout.splitlines()[-4:]))
    return r.returncode == 0


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    identity, rest = sys.argv[1], sys.argv[2:]
    opts, curl_args = split_args(rest)

    try:
        g = Guard.load(opts.engagement)
    except Exception as ex:
        print(f"✗ {ex}", file=sys.stderr)
        return 1

    url = find_url(curl_args)
    if not url:
        print("✗ no http(s) URL in the arguments", file=sys.stderr)
        return 1

    chain, hop, renewed = [], url, False
    for _ in range(6):
        try:
            code, headers, body, saved = one_request(g, identity, curl_args, hop)
        except ScopeError as ex:
            print(f"✗ {ex}", file=sys.stderr)
            if chain:
                print(f"  (stopped mid-redirect after {' → '.join(chain)})", file=sys.stderr)
            return SCOPE_BLOCK
        chain.append(f"{code} {hop}")

        # 401 only. A 403 means the server authenticated you and then refused —
        # the session is healthy and re-authenticating cannot change the answer.
        # Renewing on 403 is actively harmful during access-control work: every
        # correctly-denied cell triggers a login (a visible browser launch when
        # the recipe is `method: browser`), and the retried response can mask
        # the very refusal being measured.
        if code == "401" and identity != "anon" and not renewed \
                and not opts.no_renew and g.token_file(identity).exists():
            renewed = True
            if renew(g, identity):
                continue
            print(f"✗ could not renew {identity}'s session", file=sys.stderr)
            return AUTH_FAIL

        nxt = location_of(headers)
        if opts.follow and code.startswith("3") and nxt:
            hop = nxt if "://" in nxt else hop.split("/")[0] + "//" + \
                hop.split("/")[2] + ("" if nxt.startswith("/") else "/") + nxt
            continue
        break

    if not opts.body_only:
        print(f"=== {code}  {len(body)}b  [{identity}]  {chain[-1].split(' ', 1)[1]}")
        if len(chain) > 1:
            print("    via " + " → ".join(chain[:-1]))
        print(headers.rstrip())
        print("--- body ---")
    out = body if opts.full or len(body) <= BODY_CAP else body[:BODY_CAP]
    print(out)
    if not opts.full and len(body) > BODY_CAP:
        print(f"\n[truncated {len(body) - BODY_CAP} more bytes — full body: "
              f"{saved.relative_to(g.root)}  (re-run with --full)]")

    if opts.evidence:
        d = g.root / "evidence" / opts.evidence
        d.mkdir(parents=True, exist_ok=True)
        (d / "request.txt").write_text(f"{identity}\n{shlex.join(curl_args)}\n")
        (d / "response.txt").write_text(f"{code}\n{headers}\n{body}")
        print(f"[evidence saved: evidence/{opts.evidence}/]", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
