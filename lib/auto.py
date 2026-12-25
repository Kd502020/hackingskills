#!/usr/bin/env python3
"""The unattended loop: recon, decide what this cycle is for, run the agent, repeat.

    auto.py --engagement <dir> [--cycles N] [--interval MIN] [--max-turns N]
            [--mode authenticated] [--recon-every N] [--dry-run]

`bbhunt run` is one session with a human somewhere nearby. This is the thing
that runs for a week.

## Why a supervisor exists at all

A single agent process cannot run an engagement for a week, and the reason is
not the context window — it is that a long-lived context builds a theory of the
target and then reasons from it forever. bb-session says this outright and
prescribes short-lived workers over durable files. This is that rule made
structural: each cycle is a fresh process that inherits app-model.md,
coverage.md and candidates.jsonl and inherits no reasoning at all. A wrong
inference in cycle 3 dies with cycle 3.

So the supervisor holds no opinions about the target. It reads the files,
decides which phase of work is unfinished, and starts a process pointed at it.

## The phase decision

  no app-model.md ................ understand   (bb-test depends on it)
  unverified candidates .......... verify       (unverified findings are worth 0)
  new hosts or endpoints ......... new surface  (never picked over, best odds)
  OWASP categories untested ...... coverage     (the long tail)
  everything covered ............. depth        (business logic, chains, races)

Verification outranks new discovery on purpose. A backlog of unverified
candidates is the failure mode of every autonomous scanner ever built, and the
cure is to make the loop go and close them before it goes looking for more.

## Stopping

The loop stops on: ESCALATION.md appearing (the agent's Tier 3 stop button, and
it also stops every future cycle), a STOP file, authorization or window failing
its recheck at the top of any cycle, the cycle count, or --until. Authorization
is rechecked every cycle rather than once at the start, so a pentest window
that closes on Friday stops the Saturday cycle by itself.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import date, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import kickoff  # noqa: E402
from engagement import Engagement, PreconditionError  # noqa: E402

SHARE = Path(os.environ.get("BBHUNT_SHARE", Path.home() / ".bbhunt"))

OWASP = ["A01 Broken Access Control", "A02 Cryptographic Failures",
         "A03 Injection", "A04 Insecure Design",
         "A05 Security Misconfiguration", "A06 Vulnerable Components",
         "A07 Identification and Authentication Failures",
         "A08 Software and Data Integrity Failures",
         "A09 Logging and Monitoring Failures", "A10 SSRF"]


def c(text: str, colour: str) -> str:
    if not sys.stdout.isatty():
        return text
    codes = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "grey": 90}
    return f"\033[{codes.get(colour, 0)}m{text}\033[0m"


def banner(text: str) -> None:
    print(c(f"\n{'═' * 74}\n  {text}\n{'═' * 74}", "blue"))


def count_lines(p: Path) -> int:
    if not p.exists():
        return 0
    return len([ln for ln in p.read_text(errors="replace").splitlines() if ln.strip()])


# ------------------------------------------------------------- state

def read_state(root: Path) -> dict:
    """Everything the phase decision is allowed to depend on. Files only."""
    cands, unverified = [], []
    cf = root / "candidates.jsonl"
    if cf.exists():
        for ln in cf.read_text(errors="replace").splitlines():
            try:
                d = json.loads(ln)
            except Exception:
                continue
            cands.append(d)
            if not d.get("verified") and d.get("status") not in ("verified", "false-positive", "reported"):
                unverified.append(d)

    covered = set()
    cov = root / "coverage.md"
    if cov.exists():
        text = cov.read_text(errors="replace")
        for cat in OWASP:
            code = cat.split()[0]
            # A row naming the category and marked done in any of the usual ways.
            for ln in text.splitlines():
                if code in ln and re.search(r"(tested|cleared|complete|n/?a|✓|done)",
                                            ln, re.I):
                    covered.add(code)
                    break

    return {
        "has_model": (root / "app-model.md").exists(),
        "candidates": len(cands),
        "unverified": unverified,
        "new_hosts": count_lines(root / "delta" / "new-subs.txt"),
        "new_endpoints": count_lines(root / "delta" / "new-endpoints.txt"),
        "endpoints": count_lines(root / "raw" / "endpoints.txt"),
        "live_urls": count_lines(root / "raw" / "live-urls.txt"),
        "covered": covered,
        "uncovered": [c_ for c_ in OWASP if c_.split()[0] not in covered],
        "findings": count_lines(root / "report" / "FINDINGS.md"),
    }


def state_block(root: Path, st: dict) -> str:
    lines = [
        f"  app-model.md         {'present' if st['has_model'] else 'MISSING'}",
        f"  live URLs            {st['live_urls']}",
        f"  known endpoints      {st['endpoints']}",
        f"  new since last recon {st['new_hosts']} hosts, {st['new_endpoints']} endpoints",
        f"  candidates           {st['candidates']} total, {len(st['unverified'])} unverified",
        f"  OWASP untested       {', '.join(x.split()[0] for x in st['uncovered']) or 'none'}",
    ]
    prev = root / "state" / "cycles.jsonl"
    if prev.exists():
        rows = [json.loads(l) for l in prev.read_text().splitlines() if l.strip()]
        if rows:
            lines.append("  previous cycles:")
            for r in rows[-5:]:
                lines.append(f"    #{r.get('cycle')} {r.get('date','')} "
                             f"{r.get('phase','?'):12} → {r.get('outcome','?')}")
    return "\n".join(lines)


# ------------------------------------------------------------- phases

def choose_phase(st: dict) -> tuple[str, str, str]:
    """Return (phase, title, body). Files decide, not the supervisor's memory."""
    if not st["has_model"]:
        return ("understand", "BUILD THE APPLICATION MODEL", """\
There is no app-model.md, so nothing downstream can run properly — bb-test
cannot tell a broken authorization boundary from an intended one without a
documented permission model.

Follow bb-understand. Produce app-model.md covering: roles and what each is
supposed to reach, the objects and their identifiers, the state machines
(especially anything with an order: invite → accept, order → pay → ship,
trial → subscribe → cancel), the tenancy model, and the business rules that
have money or access attached.

Use `bbhunt browse <eng> routes /` for the SPA's real routes, `bbhunt api
<eng>` for a schema if one is exposed, and `bbhunt js <eng>` for the endpoints
that only exist inside the bundle. Read the product's own documentation and
changelog — they describe the intended model, which is what you need in order
to notice where the implementation departs from it.""")

    unv = st["unverified"]
    if len(unv) >= 3:
        sample = "\n".join(
            f"    - [{d.get('kind', '?')}] {str(d.get('url') or d.get('title') or '')[:90]}"
            for d in unv[:12])
        return ("verify", f"VERIFY {len(unv)} OPEN CANDIDATES", f"""\
There are {len(unv)} candidates on disk that nobody has proved. Unverified
observations are worth nothing — they cannot be reported and they hide the real
findings among them. Close them before looking for more.

{sample}

Follow bb-verify. For each: reproduce it independently, prove impact with the
smallest harmless action that demonstrates control, and then mark it in
candidates.jsonl with "status": "verified" or "false-positive" and the evidence
path. A candidate you cannot reproduce is a false positive — say so and move
on; that is a result, not a failure.

Findings that survive go to report/FINDINGS.md in the bb-verify format.""")

    if st["new_hosts"] or st["new_endpoints"]:
        return ("new-surface",
                f"NEW SURFACE — {st['new_hosts']} hosts, {st['new_endpoints']} endpoints", f"""\
Recon found surface that was not there last cycle. This is the highest-value
input available to you: a host that appeared this week has been tested by
nobody, and a six-month-old one has been picked over by everyone.

  delta/new-subs.txt       {st['new_hosts']} hosts
  delta/new-endpoints.txt  {st['new_endpoints']} endpoints

Work these first and work them properly: fingerprint, authenticate against them
if they share the session, run the access-control matrix on any object they
expose, and check whether they are a staging or preview build of something you
already understand — those are usually the same app with the guards off.

Then read the product changelog. Newly shipped features have had the least
testing by anyone including the vendor, and they map onto exactly this delta.""")

    if st["uncovered"]:
        todo = "\n".join(f"    - {x}" for x in st["uncovered"][:6])
        return ("coverage", "CLOSE OWASP COVERAGE GAPS", f"""\
The model exists, candidates are closed, and no new surface appeared. Work the
categories coverage.md does not yet record:

{todo}

Follow bb-test, and use references/owasp-coverage.md for what "tested" means
per category — a category is cleared when you can say what you tried and why
the app is not vulnerable, not when you glanced at it. Record each in
coverage.md as tested or n/a-with-reason as you go.""")

    return ("depth", "DEPTH — LOGIC, CHAINS, AND RACES", """\
Coverage is nominally complete, which means the generic classes are done and
what remains is the part that pays. Nothing here is findable by a scanner.

  1. Business logic. Re-read app-model.md's state machines and attack the
     transitions: skipped steps, replayed steps, steps performed out of order,
     a step performed as the wrong role. references/logic-bugs.md.
  2. Races. Every limit, quota, coupon, invite, balance and one-time token in
     the model is a check-then-write. `bbhunt race <eng> <identity> --url ...`
     puts N requests inside that window. Point it at your own accounts' data.
  3. Chains. Re-read candidates.jsonl including the false positives, and look
     for pairs: an open redirect that is worthless alone and serious next to
     the OAuth flow, an IDOR that only leaks an id that some other endpoint
     accepts. Chains are where a pile of Lows becomes one High.
  4. The parameters nobody documented. `bbhunt params <eng> --url ...` on the
     endpoints that matter most in the model — debug flags and role parameters
     hide there.

If a full pass produces nothing, say so plainly and stop. A clean result on a
well-covered target is a real outcome and padding it is worse than nothing.""")


# --------------------------------------------------------------- run

def run_cycle(root: Path, eng: Engagement, n: int, total: int, args) -> dict:
    st = read_state(root)
    phase, title, body = choose_phase(st)

    banner(f"CYCLE {n}{f'/{total}' if total else ''}  —  {phase}")
    print(state_block(root, st))

    prompt = kickoff.build(
        name=root.name, root=root, summary=eng.summary(), mode=args.mode,
        skills=HERE.parent / "skills", rate=eng.rate_limit, marker=eng.marker,
        share=SHARE, unattended=True,
    ) + kickoff.CYCLE.format(
        n=n, of=f"/{total}" if total else "", focus_title=title,
        focus_body=body, state=state_block(root, st), max_turns=args.max_turns)

    (root / "runs").mkdir(exist_ok=True)
    (root / f"kickoff-cycle-{n}.md").write_text(prompt)

    settings = root / ".claude-settings.json"
    argv = ["claude", "-p", prompt,
            "--add-dir", str(HERE.parent / "skills"),
            "--add-dir", str(root),
            "--permission-mode", "acceptEdits",
            "--max-turns", str(args.max_turns)]
    if settings.exists():
        argv += ["--settings", str(settings)]

    if args.dry_run or not shutil.which("claude"):
        if not shutil.which("claude"):
            print(c("\n  'claude' CLI not found — printing the cycle brief instead.",
                    "yellow"))
        print(c(f"  brief: {root / f'kickoff-cycle-{n}.md'}", "grey"))
        print(c(f"  would run: claude -p <brief> --max-turns {args.max_turns}", "grey"))
        return {"cycle": n, "phase": phase, "outcome": "dry-run"}

    log = root / "runs" / f"cycle-{n}-{date.today():%Y%m%d-%H%M}.log"
    print(c(f"\n  agent running — log: {log.relative_to(root)}", "green"))
    t0 = time.time()
    with log.open("w") as f:
        proc = subprocess.run(argv, cwd=root, stdout=f,
                              stderr=subprocess.STDOUT,
                              env=dict(os.environ, BBHUNT_ENG=str(root)))
    mins = (time.time() - t0) / 60

    after = read_state(root)
    outcome = (f"+{after['candidates'] - st['candidates']} candidates, "
               f"+{after['findings'] - st['findings']} findings, {mins:.0f}m")
    print(c(f"  cycle {n} done in {mins:.0f}m (exit {proc.returncode}) — {outcome}",
            "green" if proc.returncode == 0 else "yellow"))

    return {"cycle": n, "date": f"{datetime.now():%Y-%m-%d %H:%M}", "phase": phase,
            "outcome": outcome, "exit": proc.returncode, "minutes": round(mins, 1),
            "candidates_before": st["candidates"], "candidates_after": after["candidates"],
            "log": str(log.relative_to(root))}


def should_stop(root: Path) -> str | None:
    if (root / "ESCALATION.md").exists():
        return ("ESCALATION.md exists — the agent hit a Tier 3 and stopped. "
                "Read it; the loop will not start another cycle until it is "
                "resolved and the file is removed.")
    if (root / "STOP").exists():
        return "STOP file present."
    return None


def main() -> int:
    ap = argparse.ArgumentParser(prog="auto.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--cycles", type=int, default=0, help="0 = until stopped")
    ap.add_argument("--interval", type=int, default=60, help="minutes between cycles")
    ap.add_argument("--max-turns", type=int, default=120, help="turn budget per cycle")
    ap.add_argument("--mode", default="authenticated",
                    choices=["authenticated", "unauthenticated"])
    ap.add_argument("--recon-every", type=int, default=4,
                    help="re-run recon every N cycles (1 = every cycle)")
    ap.add_argument("--until", help="stop after this date, YYYY-MM-DD")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    root = Path(args.engagement).resolve()
    if not (root / "scope.yaml").exists():
        print(c(f"✗ no scope.yaml in {root}", "red"), file=sys.stderr)
        return 1

    banner(f"bbhunt auto — {root.name}")
    print(f"  cycles: {args.cycles or 'until stopped'}   interval: {args.interval}m"
          f"   turns/cycle: {args.max_turns}   recon every: {args.recon_every}")
    print(c(f"  stop it with:  touch {root}/STOP", "grey"))

    n = 0
    history: list[dict] = []
    while True:
        n += 1
        if args.cycles and n > args.cycles:
            print(c(f"\n✓ {args.cycles} cycles complete.", "green"))
            break
        if args.until and str(date.today()) > args.until:
            print(c(f"\n✓ reached --until {args.until}.", "green"))
            break
        if (reason := should_stop(root)):
            print(c(f"\n■ stopping: {reason}", "yellow"))
            break

        # Rechecked every cycle, not once at the start. A window that closes
        # overnight has to stop the morning cycle without anyone present.
        try:
            eng = Engagement.load(root)
            eng.check_authorization()
        except (PreconditionError, SystemExit) as ex:
            print(c(f"\n■ authorization stopped the loop before cycle {n}:", "red"))
            print(f"  {ex}")
            print(c("  This is not a bug and not something to route around.", "grey"))
            break

        if args.recon_every and (n - 1) % args.recon_every == 0:
            banner(f"recon — cycle {n}")
            if args.dry_run:
                print(c("  (dry run: recon skipped)", "grey"))
            else:
                subprocess.call(
                    ["bash", str(HERE / "recon.sh")],
                    env=dict(os.environ, ENG_ROOT=str(root),
                             RATE=str(eng.rate_limit),
                             ID_HEADER=eng.identifying_header,
                             ACTIVE="1" if eng.active_scanning_allowed else "0",
                             SCOPE_FILTER=str(HERE / "scope_filter.py")))

        rec = run_cycle(root, eng, n, args.cycles, args)
        history.append(rec)
        with (root / "state" / "cycles.jsonl").open("a") as f:
            f.write(json.dumps(rec) + "\n")

        if (reason := should_stop(root)):
            print(c(f"\n■ stopping after cycle {n}: {reason}", "yellow"))
            break
        if args.dry_run:
            print(c("\n  (dry run: one cycle only)", "grey"))
            break

        print(c(f"\n  sleeping {args.interval}m before cycle {n + 1} — "
                f"touch {root.name}/STOP to end after this", "grey"))
        try:
            time.sleep(args.interval * 60)
        except KeyboardInterrupt:
            print(c("\n■ interrupted between cycles — state is on disk", "yellow"))
            break

    banner("summary")
    for r in history:
        print(f"  #{r['cycle']:<3} {r['phase']:12} {r['outcome']}")
    st = read_state(root)
    print(f"\n  candidates {st['candidates']} ({len(st['unverified'])} unverified)"
          f"   findings {st['findings']}")
    if (root / "ESCALATION.md").exists():
        print(c(f"\n  ⚠ {root / 'ESCALATION.md'} needs a human. Read it first.", "yellow"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
