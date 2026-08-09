#!/usr/bin/env python3
"""The access-control matrix, run mechanically.

The matrix is the most mechanical work in an engagement and the easiest to get
subtly wrong by hand: forget the owner baseline and a 404 for the second
identity reads as a fix; assert on the status code and every filtered 200 looks
like a breach. Both mistakes produce reports that die in triage.

So it runs here, in code, with the two rules that decide correctness:

  1. The owner's baseline is established first. No baseline, no test — if the
     owner cannot reach the resource either, nobody's response means anything.
  2. A 200 is not access. The verdict is whether the owner's actual data came
     back, which means you name that data up front.

    matrix.py probe --owner user_a --as user_b,anon \\
        --request "GET /api/v1/documents/7f3a" --owner-data "Quarterly plan"

    matrix.py run --spec matrix.yaml        # a resource table, walked in full

Spec file:

    base: https://app.example.com
    identities: [user_a, user_b, anon, user_c, admin_a]
    resources:
      - name: document
        owner: user_a
        request: "GET /api/v1/documents/7f3a"
        owner_data: ["Quarterly plan", "user_a+bb@you.dev"]
      - name: document-delete
        owner: user_a
        request: "DELETE /api/v1/documents/7f3a"
        expect_owner: 204
        destructive: true          # only ever against your own test accounts

Output is candidates.jsonl with verified:false, because nothing in here is a
finding. Anomalous cells go to bb-verify, which rebuilds them from scratch and
tries to disprove them.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml  # noqa: E402

from net import Guard, ScopeError  # noqa: E402
from req import one_request  # noqa: E402

# What a 200 means depends on who got it.
CLASSES = {
    "anon": ("auth-bypass", "an endpoint that should require a session did not"),
    "same-tenant-peer": ("bac-horizontal", "one user reached another's resource"),
    "other-tenant": ("tenant-isolation", "a resource crossed a tenant boundary"),
    "higher-privilege": ("bac-vertical-expected",
                         "may be legitimate — check the app's own rules"),
    "lower-privilege": ("bac-vertical", "a lower role reached a higher role's resource"),
}
RANK = {"guest": 0, "viewer": 1, "readonly": 1, "standard": 2, "member": 2,
        "user": 2, "billing": 3, "manager": 3, "admin": 4, "owner": 5, "superadmin": 6}


def relation(g: Guard, owner: str, other: str) -> str:
    if other == "anon":
        return "anon"
    ids = {i.id: i for i in g.eng.identities}
    o, x = ids.get(owner), ids.get(other)
    if not o or not x:
        return "same-tenant-peer"
    if (o.tenant or "") != (x.tenant or ""):
        return "other-tenant"
    ro, rx = RANK.get((o.role or "").lower(), 2), RANK.get((x.role or "").lower(), 2)
    if rx > ro:
        return "higher-privilege"
    if rx < ro:
        return "lower-privilege"
    return "same-tenant-peer"


def parse_request(spec: str, base: str) -> tuple[str, str, list[str]]:
    """"POST /api/x {\"a\":1}" -> (method, url, curl args)"""
    parts = shlex.split(spec) if spec.strip().startswith(("GET", "POST", "PUT", "PATCH",
                                                          "DELETE", "HEAD", "OPTIONS")) \
        else ["GET", spec]
    method, path = parts[0].upper(), parts[1]
    body = parts[2] if len(parts) > 2 else ""
    url = path if "://" in path else base.rstrip("/") + "/" + path.lstrip("/")
    args = ["-X", method]
    if body:
        args += ["-H", "Content-Type: application/json", "-d", body]
    return method, url, args


def hit(g: Guard, identity: str, args: list[str], url: str) -> dict:
    try:
        code, headers, body, saved = one_request(g, identity, args, url)
    except ScopeError as ex:
        return {"status": "SCOPE", "body": str(ex), "len": 0, "saved": ""}
    return {"status": code, "body": body, "len": len(body),
            "saved": str(saved.relative_to(g.root))}


def verdict(rel: str, r: dict, owner_data: list[str], owner_len: int) -> tuple[str, str]:
    code = r["status"]
    leaked = [d for d in owner_data if d and d in r["body"]]

    if code == "SCOPE":
        return "blocked", r["body"]
    if code in ("401", "403", "404"):
        return "expected", f"{code} — access control holding"
    if not code.startswith("2"):
        return "other", f"{code} — not a denial, not a success; worth reading"
    if owner_data and not leaked:
        return "filtered", ("200 but none of the owner's data came back — this is "
                            "access control working, not a finding")
    if not owner_data:
        return "unknown", ("200, but no owner_data was named so nothing can be "
                           "asserted. Name the data and re-run.")
    cls, why = CLASSES[rel]
    return "ANOMALY", f"200 with owner data present ({', '.join(leaked)[:60]}) — {why}"


def walk(g: Guard, base: str, res: dict, identities: list[str]) -> list[dict]:
    owner = res.get("owner") or identities[0]
    method, url, args = parse_request(res["request"], base)
    name = res.get("name") or url.rsplit("/", 1)[-1]
    owner_data = res.get("owner_data") or []
    if isinstance(owner_data, str):
        owner_data = [owner_data]

    print(f"\n  {method} {url}")
    print(f"  owner {owner}" + (f"   asserting on {owner_data!r}" if owner_data
                                else "   ⚠ no owner_data named"))

    if res.get("destructive"):
        print("  ⚠ destructive request. Valid only because every identity here is")
        print("    one you control. Never against a resource you did not create.")

    baseline = hit(g, owner, args, url)
    ok_codes = [str(res.get("expect_owner", ""))] if res.get("expect_owner") else []
    baseline_ok = (baseline["status"].startswith("2")
                   or baseline["status"] in ok_codes)
    print(f"    {owner:12} {baseline['status']:5} {baseline['len']:>7}b   baseline")

    if not baseline_ok:
        print(f"    ✗ no baseline — the owner cannot reach this either. Every other")
        print(f"      identity's response is meaningless. Fix the resource id first.")
        return []
    if owner_data:
        missing = [d for d in owner_data if d not in baseline["body"]]
        if missing:
            print(f"    ✗ owner_data {missing!r} is not in the owner's own response.")
            print(f"      The assertion would never fire. Take the strings from the")
            print(f"      baseline body ({baseline['saved']}) and re-run.")
            return []

    rows = []
    for ident in identities:
        if ident == owner:
            continue
        rel = relation(g, owner, ident)
        r = hit(g, ident, args, url)
        v, why = verdict(rel, r, owner_data, baseline["len"])
        mark = {"ANOMALY": "!!", "expected": "  ", "filtered": " ·",
                "other": " ?", "unknown": " ?", "blocked": " x"}[v]
        print(f" {mark} {ident:12} {r['status']:5} {r['len']:>7}b   {rel:18} {why}")
        rows.append({"identity": ident, "relation": rel, "status": r["status"],
                     "len": r["len"], "verdict": v, "why": why, "body": r["saved"]})

    anomalies = [x for x in rows if x["verdict"] == "ANOMALY"]
    out = []
    for x in anomalies:
        cls, _ = CLASSES[x["relation"]]
        out.append({
            "id": f"c-{name}-{x['identity']}", "class": cls, "date": str(date.today()),
            "endpoint": f"{method} {url}", "resource": name,
            "baseline": {"identity": owner, "status": baseline["status"],
                         "len": baseline["len"]},
            "observed": {"identity": x["identity"], "status": x["status"],
                         "len": x["len"], "contains_owner_data": True,
                         "relation": x["relation"]},
            "asserted_on": owner_data, "evidence": x["body"], "verified": False,
        })
    return out


def emit(g: Guard, cands: list[dict]) -> None:
    if not cands:
        print("\n  no anomalous cells. Record the coverage in coverage.md — a walked")
        print("  matrix that found nothing is a complete coverage entry, not a gap.")
        return
    p = g.root / "candidates.jsonl"
    with p.open("a") as f:
        for c in cands:
            f.write(json.dumps(c) + "\n")
    print(f"\n  {len(cands)} candidate(s) appended to candidates.jsonl — all "
          f"verified:false.")
    print("  Next: bb-verify. Nothing here is a finding until a clean rebuild")
    print("  reproduces it and survives the adversarial pass.")
    g.note(f"matrix walk produced {len(cands)} candidate(s)")


def cmd_probe(g: Guard, a) -> int:
    base = a.base or (g.eng.targets[0] if g.eng.targets else "")
    idents = [i.strip() for i in a.as_.split(",") if i.strip()]
    res = {"name": a.name or "probe", "owner": a.owner, "request": a.request,
           "owner_data": a.owner_data or [], "destructive": a.destructive,
           "expect_owner": a.expect_owner}
    emit(g, walk(g, base, res, [a.owner] + idents))
    return 0


def cmd_run(g: Guard, a) -> int:
    spec = yaml.safe_load(Path(a.spec).read_text()) or {}
    base = spec.get("base") or (g.eng.targets[0] if g.eng.targets else "")
    idents = spec.get("identities") or [i.id for i in g.eng.identities] + ["anon"]
    all_c = []
    for res in spec.get("resources") or []:
        all_c += walk(g, base, res, idents)
    emit(g, all_c)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("probe", help="one resource across several identities")
    p.add_argument("--owner", required=True)
    p.add_argument("--as", dest="as_", required=True, help="comma list, e.g. user_b,anon")
    p.add_argument("--request", required=True, help='"GET /api/v1/documents/7f3a"')
    p.add_argument("--owner-data", action="append",
                   help="string that must appear for the cell to count (repeatable)")
    p.add_argument("--name")
    p.add_argument("--base")
    p.add_argument("--expect-owner", help="baseline status if not 2xx, e.g. 204")
    p.add_argument("--destructive", action="store_true")
    p.set_defaults(fn=cmd_probe)

    r = sub.add_parser("run", help="walk a resource table")
    r.add_argument("--spec", required=True)
    r.set_defaults(fn=cmd_run)

    a = ap.parse_args()
    return a.fn(Guard.load(a.engagement), a)


if __name__ == "__main__":
    sys.exit(main())
