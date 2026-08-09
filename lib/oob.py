#!/usr/bin/env python3
"""Out-of-band callbacks — the difference between "possible SSRF" and a finding.

Blind classes have no visible response. A server-side fetch that returns 200
whatever you give it, an XML parser that swallows errors, a webhook that fires
somewhere you cannot see: without a callback channel these are all theoretical,
and "theoretical SSRF with no confirmation" is exactly what bb-verify throws
away. With one, the same test produces a timestamped DNS or HTTP hit from the
target's own infrastructure, which is mechanical proof.

    oob.py start                     # bring up the listener, print the domain
    oob.py payload --tag ssrf-14     # a unique host to put in the parameter
    oob.py check  --tag ssrf-14 --wait 30
    oob.py log                       # everything received this session
    oob.py stop

Tags matter. One domain shared across forty tests produces a hit nobody can
attribute; a per-hypothesis tag means the callback names the hypothesis that
caused it. Use one tag per candidate and record it in the candidate record.

The listener is a public interactsh server by default, so the callback data
leaves your machine — that is inherent to how OOB works, and it is why the
payloads carry a tag and nothing else. Never put a token, a hostname from the
target's internal network, or any response content into the payload label.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from net import Guard  # noqa: E402

DOMAIN_RE = re.compile(r"^([a-z0-9]{10,}\.oast\.[a-z]+)$", re.I)


def paths(g: Guard) -> tuple[Path, Path, Path, Path]:
    s = g.root / "state"
    s.mkdir(exist_ok=True)
    return s / "oob-domain.txt", s / "oob.pid", s / "interactsh.jsonl", s / "oob-stdout.log"


def client_health(out_f: Path) -> str | None:
    """Detect a listener that is receiving callbacks it cannot read.

    An interactsh-client older than the server it registers with gets the
    interactions and fails to decrypt them, logging 'Could not unmarshal
    interaction data'. The JSON log then stays empty, which looks exactly like
    "the target never called back" — a false negative on the one class of bug
    that has no other signal. Never let that pass silently.
    """
    if not out_f.exists():
        return None
    log = out_f.read_text(errors="replace")
    if "Could not unmarshal interaction data" in log:
        return ("interactions ARE arriving but this client cannot decrypt them — "
                "it is older than the server.\n"
                "  Callbacks are being lost, so a blind finding would read as "
                "'no interaction'.\n"
                "  Fix:  go install github.com/projectdiscovery/interactsh/cmd/"
                "interactsh-client@latest\n"
                "        (needs Go >= 1.24; check with `go version`)\n"
                "  Until then, treat every blind-class result from this channel as "
                "unusable and use a timing or error differential instead.")
    return None


def running(pidfile: Path) -> int:
    try:
        pid = int(pidfile.read_text().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return 0


def cmd_start(g: Guard, a) -> int:
    dom_f, pid_f, log_f, out_f = paths(g)
    if running(pid_f):
        print(f"  already running (pid {running(pid_f)}), domain "
              f"{dom_f.read_text().strip()}")
        return 0
    if not shutil.which("interactsh-client"):
        print("✗ interactsh-client not installed:\n"
              "  go install github.com/projectdiscovery/interactsh/cmd/"
              "interactsh-client@latest")
        return 1

    out = out_f.open("w")
    proc = subprocess.Popen(
        ["interactsh-client", "-server", a.server, "-json", "-o", str(log_f)],
        stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    pid_f.write_text(str(proc.pid))

    for _ in range(80):
        time.sleep(0.25)
        for ln in out_f.read_text(errors="replace").splitlines():
            m = DOMAIN_RE.match(ln.strip().split()[-1] if ln.strip() else "")
            if m:
                dom_f.write_text(m.group(1))
                print(f"  listener up (pid {proc.pid}), domain {m.group(1)}")
                print(f"  payloads:  bbhunt oob {g.root.name} payload --tag <candidate-id>")
                g.note(f"OOB listener up on {m.group(1)}")
                # A version mismatch only shows up once an interaction arrives,
                # so also probe the channel end to end before trusting it.
                if "outdated" in out_f.read_text(errors="replace"):
                    print("  ⚠ client reports itself outdated. Verify the channel "
                          "before relying on it:")
                    print(f"      H=$(bbhunt oob {g.root.name} payload --tag selfcheck "
                          f"--quiet); curl -s \"http://$H/\" >/dev/null")
                    print(f"      bbhunt oob {g.root.name} check --tag selfcheck --wait 25")
                return 0
        if proc.poll() is not None:
            print(f"✗ interactsh-client exited:\n{out_f.read_text()[-400:]}")
            return 1
    print(f"✗ no domain after 20s. output:\n{out_f.read_text()[-400:]}")
    return 1


def cmd_payload(g: Guard, a) -> int:
    dom_f, _, _, _ = paths(g)
    if not dom_f.exists():
        print("✗ no listener. run: bbhunt oob <engagement> start")
        return 1
    dom = dom_f.read_text().strip()
    tag = re.sub(r"[^a-z0-9-]", "-", (a.tag or "t").lower())[:40]
    host = f"{tag}.{dom}"
    print(host)
    if not a.quiet:
        print(f"\n  http://{host}/          server-side fetch / SSRF parameter",
              file=sys.stderr)
        print(f"  {host}                  DNS-only, survives egress filtering "
              f"that blocks HTTP", file=sys.stderr)
        print(f"\n  then:  bbhunt oob {g.root.name} check --tag {tag} --wait 30",
              file=sys.stderr)
    return 0


def interactions(g: Guard, tag: str | None = None) -> list[dict]:
    _, _, log_f, _ = paths(g)
    if not log_f.exists():
        return []
    out = []
    for ln in log_f.read_text(errors="replace").splitlines():
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if tag and tag.lower() not in json.dumps(d).lower():
            continue
        out.append(d)
    return out


def cmd_check(g: Guard, a) -> int:
    deadline = time.time() + (a.wait or 0)
    while True:
        hits = interactions(g, a.tag)
        if hits or time.time() >= deadline:
            break
        time.sleep(2)

    if not hits:
        _, _, _, out_f = paths(g)
        broken = client_health(out_f)
        if broken:
            print(f"  ✗ CHANNEL BROKEN — {broken}")
            return 2
        print(f"  no interaction{f' for tag {a.tag}' if a.tag else ''} "
              f"after {a.wait or 0}s.")
        print("  That is not proof of absence — egress may be filtered. Try the")
        print("  DNS-only payload, then fall back to a timing or error-based signal.")
        return 1

    print(f"  {len(hits)} interaction(s):")
    for h in hits:
        print(f"    {h.get('timestamp', '')[:19]}  {h.get('protocol', '?').upper():5} "
              f"from {h.get('remote-address', '?')}  {h.get('full-id', '')}")
        ua = re.search(r"(?im)^user-agent:\s*(.+)$", h.get("raw-request", "") or "")
        if ua:
            print(f"           ua: {ua.group(1).strip()[:120]}")
    print("\n  The source address is the target's egress, not yours — record it in")
    print("  the candidate. bb-verify will re-run this from a clean environment.")
    g.note(f"OOB hit{'s' if len(hits) > 1 else ''} for tag {a.tag}: {len(hits)}")
    return 0


def cmd_log(g: Guard, a) -> int:
    hits = interactions(g)
    print(f"  {len(hits)} interactions this engagement")
    for h in hits[-30:]:
        print(f"    {h.get('timestamp', '')[:19]}  {h.get('protocol', '?').upper():5} "
              f"{h.get('full-id', '')}")
    return 0


def cmd_stop(g: Guard, a) -> int:
    _, pid_f, _, _ = paths(g)
    pid = running(pid_f)
    if not pid:
        print("  not running")
        return 0
    os.killpg(os.getpgid(pid), signal.SIGTERM) if hasattr(os, "killpg") else os.kill(pid, 15)
    pid_f.unlink(missing_ok=True)
    print(f"  stopped (pid {pid})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("start"); s.add_argument("--server", default="oast.pro")
    s.set_defaults(fn=cmd_start)
    p = sub.add_parser("payload"); p.add_argument("--tag"); p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_payload)
    c = sub.add_parser("check"); c.add_argument("--tag"); c.add_argument("--wait", type=int, default=20)
    c.set_defaults(fn=cmd_check)
    sub.add_parser("log").set_defaults(fn=cmd_log)
    sub.add_parser("stop").set_defaults(fn=cmd_stop)

    a = ap.parse_args()
    return a.fn(Guard.load(a.engagement), a)


if __name__ == "__main__":
    sys.exit(main())
