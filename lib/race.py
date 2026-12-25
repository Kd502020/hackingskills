#!/usr/bin/env python3
"""Race-condition harness: N requests that arrive together, and a verdict.

    race.py <identity> --url URL [-X POST] [-H 'K: V'] [-d BODY] [--count 20]
    race.py <identity> --url URL --expect-unique   # every response should differ
    race.py user_a --url https://app/api/coupon --method POST \\
            -d '{"code":"WELCOME10"}' --count 20 --baseline

Why this is its own tool rather than a loop around ./bbq.sh: a limit that is
enforced once per second cannot be raced by requests sent one per second. The
whole class — a coupon redeemed twice, a balance withdrawn twice, an invite
consumed by eleven people, a 2FA code tried past its attempt cap — lives in the
window between a check and the write that follows it, and that window is
usually under a millisecond wide. Requests have to land inside it.

The technique is last-byte synchronisation, which is what makes the window
reachable over the public internet. Each connection is opened, and everything
except the final byte of the request is written. All the connections then wait
on a barrier. When it releases, every connection writes its last byte at once,
so the target's parsers finish at the same instant regardless of how uneven the
network path was on the way there.

## What this deliberately is not

It is not load testing, and the difference is not a matter of degree. The
default is 20 requests and the ceiling is 50; a limit that does not break in 20
concurrent attempts does not need 5,000 to prove the point, and 5,000 is an
availability test nobody authorized. --count above the ceiling is refused
rather than clamped, because silently sending less than asked is its own kind
of wrong answer.

The burst takes one slot from the engagement's shared rate limit and is written
to the trace as a burst, with its size. It is Tier 2 by construction: it
creates artifacts (whatever got double-redeemed) and it is visible in the
target's logs as exactly what it is. Point it at your own test accounts' data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from net import Guard, ScopeError  # noqa: E402
from req import auth_args  # noqa: E402

MAX_COUNT = 50
CONNECT_TIMEOUT = 15
READ_TIMEOUT = 25


def c(text: str, colour: str) -> str:
    if not sys.stdout.isatty():
        return text
    codes = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "grey": 90}
    return f"\033[{codes.get(colour, 0)}m{text}\033[0m"


def header_pairs(g: Guard, identity: str, extra: list[str]) -> list[tuple[str, str]]:
    """Engagement headers, the identity's credential, then the caller's -H."""
    out = list(g.headers().items())
    a = auth_args(g, identity)
    for i in range(0, len(a) - 1, 2):
        if a[i] == "-H" and ":" in a[i + 1]:
            k, v = a[i + 1].split(":", 1)
            out.append((k.strip(), v.strip()))
    for h in extra:
        if ":" in h:
            k, v = h.split(":", 1)
            out.append((k.strip(), v.strip()))
    return out


def cookie_header(g: Guard, identity: str) -> str:
    """Read the identity's jar directly — this path does not go through curl.

    Netscape cookie jar: domain, flag, path, secure, expiry, name, value.
    """
    jar = g.jar(identity)
    if not jar.exists():
        return ""
    pairs = []
    for ln in jar.read_text(errors="replace").splitlines():
        if ln.startswith("#") and not ln.startswith("#HttpOnly_"):
            continue
        f = ln.replace("#HttpOnly_", "").split("\t")
        if len(f) >= 7 and f[5]:
            pairs.append(f"{f[5]}={f[6]}")
    return "; ".join(pairs)


class Racer(threading.Thread):
    """One connection. Writes everything but the last byte, waits, then fires.

    The wait is an Event rather than a Barrier on purpose. A Barrier sized to
    the request count means one refused connection deadlocks every other thread
    and the whole run reports nothing — and a server under N simultaneous
    connections refusing one or two is normal. With an Event, the coordinator
    releases whoever got primed and the rest are reported as errors.
    """

    def __init__(self, idx: int, host: str, port: int, tls: bool,
                 head: bytes, tail: bytes, gate: threading.Event,
                 primed: list, results: list):
        super().__init__(daemon=True)
        self.idx, self.host, self.port, self.tls = idx, host, port, tls
        self.head, self.tail = head, tail
        self.gate, self.primed, self.results = gate, primed, results

    def run(self) -> None:
        rec = {"i": self.idx}
        sock = None
        try:
            sock = socket.create_connection((self.host, self.port), CONNECT_TIMEOUT)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=self.host)
            sock.sendall(self.head)          # everything but the last byte

            self.primed.append(self.idx)     # tell the coordinator we are ready
            if not self.gate.wait(timeout=45):
                raise TimeoutError("coordinator never released the gate")
            t0 = time.perf_counter()
            sock.sendall(self.tail)          # the synchronised byte

            sock.settimeout(READ_TIMEOUT)
            chunks, total = [], 0
            while total < 262144:
                try:
                    b = sock.recv(65536)
                except (socket.timeout, ssl.SSLError):
                    break
                if not b:
                    break
                chunks.append(b)
                total += len(b)
                if b"\r\n\r\n" in b"".join(chunks) and total > 1024:
                    # Enough to compare on; don't wait out keep-alive.
                    if len(chunks) > 1 or total > 8192:
                        break
            raw = b"".join(chunks).decode("utf-8", "replace")
            rec["ms"] = round((time.perf_counter() - t0) * 1000, 1)
            head, _, body = raw.partition("\r\n\r\n")
            rec["status"] = head.split(" ")[1] if " " in head.split("\n")[0] else "???"
            rec["len"] = len(body)
            rec["hash"] = hashlib.sha256(body.encode()).hexdigest()[:10]
            rec["body"] = body[:400]
        except Exception as ex:
            rec["error"] = f"{type(ex).__name__}: {ex}"
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        self.results.append(rec)


def build_request(url: str, method: str, headers: list[tuple[str, str]],
                  cookie: str, body: bytes) -> tuple[bytes, bytes]:
    """Serialise the request, split so the final byte can be held back."""
    p = urlsplit(url)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query

    lines = [f"{method} {path} HTTP/1.1", f"Host: {p.netloc}"]
    seen = set()
    for k, v in headers:
        if k.lower() in ("host", "content-length", "connection", "cookie"):
            continue
        lines.append(f"{k}: {v}")
        seen.add(k.lower())
    if cookie:
        lines.append(f"Cookie: {cookie}")
    if body and "content-type" not in seen:
        lines.append("Content-Type: application/json")
    lines.append("Connection: close")
    if body:
        lines.append(f"Content-Length: {len(body)}")

    raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
    # Hold back one byte. With a body that is the body's last byte; without
    # one it is the final newline of the header block, which works the same way.
    return raw[:-1], raw[-1:]


def main() -> int:
    ap = argparse.ArgumentParser(prog="race.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("identity", help="identity whose session to race with, or 'anon'")
    ap.add_argument("--url", required=True)
    ap.add_argument("-X", "--method", default="GET")
    ap.add_argument("-H", "--header", action="append", default=[])
    ap.add_argument("-d", "--data", default="")
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--engagement")
    ap.add_argument("--baseline", action="store_true",
                    help="send one request alone first, to know what a normal "
                         "single response looks like")
    ap.add_argument("--expect-unique", action="store_true",
                    help="invert the verdict: identical responses are the bug "
                         "(e.g. an endpoint that should mint a unique token)")
    a = ap.parse_args()

    if a.count > MAX_COUNT:
        print(c(f"✗ --count {a.count} exceeds the ceiling of {MAX_COUNT}.", "red"),
              file=sys.stderr)
        print("  A limit that survives 50 simultaneous attempts is not losing a\n"
              "  race; past this it stops being a race test and becomes a load\n"
              "  test, which no engagement here authorizes.", file=sys.stderr)
        return 2
    if a.count < 2:
        print(c("✗ --count must be at least 2 to race anything", "red"), file=sys.stderr)
        return 2

    try:
        g = Guard.load(a.engagement)
        g.gate(a.url)
    except ScopeError as ex:
        print(c(f"✗ {ex}", "red"), file=sys.stderr)
        return 66
    except Exception as ex:
        print(c(f"✗ {ex}", "red"), file=sys.stderr)
        return 1

    p = urlsplit(a.url)
    tls = p.scheme == "https"
    port = p.port or (443 if tls else 80)
    host = p.hostname
    body = a.data.encode()
    heads = header_pairs(g, a.identity, a.header)
    cookie = cookie_header(g, a.identity)
    head, tail = build_request(a.url, a.method.upper(), heads, cookie, body)

    print(c(f"\n▸ race  {a.method.upper()} {a.url}", "blue"))
    print(f"  identity: {a.identity}   concurrency: {a.count}   "
          f"session cookie: {'yes' if cookie else 'no'}")

    base = None
    if a.baseline:
        g.throttle()
        solo: list = []
        open_gate = threading.Event()
        open_gate.set()
        t = Racer(-1, host, port, tls, head, tail, open_gate, [], solo)
        t.start(); t.join(timeout=40)
        base = solo[0] if solo else None
        if base and "error" not in base:
            print(c(f"  baseline (1 request): {base['status']}  "
                    f"{base['len']}b  {base['ms']}ms  hash={base['hash']}", "grey"))
        else:
            print(c(f"  baseline failed: {base.get('error') if base else 'no response'}",
                    "yellow"))

    # One slot from the shared limit for the whole burst, and the trace records
    # it as a burst rather than as one request.
    g.throttle()
    results: list = []
    primed: list = []
    gate = threading.Event()
    threads = [Racer(i, host, port, tls, head, tail, gate, primed, results)
               for i in range(a.count)]
    for t in threads:
        t.start()

    # Release as soon as everyone is primed. If some connections never get
    # there, release the ones that did rather than losing the whole run —
    # 17 simultaneous requests still answers the question.
    deadline = time.time() + CONNECT_TIMEOUT + 5
    while len(primed) + len(results) < a.count and time.time() < deadline:
        time.sleep(0.002)
    if len(primed) < a.count:
        print(c(f"  {len(primed)}/{a.count} connections primed — racing those",
                "yellow"))
    t0 = time.perf_counter()
    gate.set()
    for t in threads:
        t.join(timeout=60)
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ok = [r for r in results if "error" not in r]
    errs = [r for r in results if "error" in r]
    print(f"\n  {len(ok)}/{a.count} responded in {elapsed}ms"
          + (c(f"   ({len(errs)} failed)", "yellow") if errs else ""))
    if errs:
        for e in Counter(r["error"] for r in errs).most_common(3):
            print(c(f"    {e[1]}× {e[0]}", "grey"))
    if not ok:
        print(c("  nothing to compare — the connections never completed", "red"))
        return 1

    groups = Counter((r["status"], r["hash"]) for r in ok)
    print(c("\n  response groups", "blue"))
    for (status, h), n in groups.most_common():
        sample = next(r for r in ok if r["status"] == status and r["hash"] == h)
        print(f"    {n:3}×  {status}  {sample['len']:>7}b  hash={h}  "
              f"{sample['ms']:>7}ms")
        print(c(f"          {sample['body'][:150].strip()}", "grey"))

    # The verdict. Normally a limit holds when exactly one request wins;
    # --expect-unique inverts it for endpoints that should never collide.
    successes = [r for r in ok if r["status"].startswith("2")]
    verdict, note = "INCONCLUSIVE", ""
    if a.expect_unique:
        uniq = {r["hash"] for r in successes}
        if successes and len(uniq) < len(successes):
            verdict = "COLLISION"
            note = (f"{len(successes)} successful responses share only "
                    f"{len(uniq)} distinct bodies — values that must be unique "
                    f"are being handed out twice.")
        elif successes:
            verdict = "HOLDS"
            note = f"all {len(successes)} successful responses are distinct."
    else:
        if len(successes) > 1:
            verdict = "RACE"
            note = (f"{len(successes)} of {len(ok)} requests succeeded "
                    f"simultaneously. If this endpoint is meant to be usable "
                    f"once, the check and the write are not atomic.")
        elif len(successes) == 1:
            verdict = "HOLDS"
            note = ("exactly one request succeeded — the limit is enforced "
                    "atomically, or serialised by a lock.")
        else:
            note = ("no request succeeded. Either the precondition was already "
                    "consumed, or the identity cannot reach this endpoint at "
                    "all — check with a single ./bbq.sh first.")

    colour = {"RACE": "red", "COLLISION": "red", "HOLDS": "green"}.get(verdict, "yellow")
    print(c(f"\n  verdict: {verdict}", colour))
    print(f"  {note}")

    rec = {"tool": "race", "url": a.url, "method": a.method.upper(),
           "identity": a.identity, "count": a.count, "burst_ms": elapsed,
           "verdict": verdict, "responded": len(ok), "errors": len(errs),
           "successes": len(successes),
           "groups": [{"status": s, "hash": h, "n": n} for (s, h), n in groups.items()],
           "baseline": base}
    g.trace(rec)
    g.note(f"race {a.method.upper()} {a.url} ×{a.count} → {verdict}")

    out = g.root / "raw" / "race.jsonl"
    with out.open("a") as f:
        f.write(json.dumps(rec, default=str) + "\n")

    if verdict in ("RACE", "COLLISION"):
        with (g.root / "candidates.jsonl").open("a") as f:
            f.write(json.dumps({
                "kind": "race-condition", "source": "race", "url": a.url,
                "method": a.method.upper(), "identity": a.identity,
                "verdict": verdict, "successes": len(successes),
                "count": a.count, "evidence": str(out.relative_to(g.root)),
                "note": "Re-run to confirm it reproduces — a single burst can "
                        "win by luck. Then establish what the duplicate is "
                        "worth: a doubled coupon and a doubled withdrawal are "
                        "the same bug and very different reports."}) + "\n")
        print(c("\n  Recorded as a candidate. Re-run before reporting — one "
                "burst is not\n  reproducibility, and triage will ask.", "yellow"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
