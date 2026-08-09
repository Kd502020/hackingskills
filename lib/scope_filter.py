#!/usr/bin/env python3
"""Deterministic in/out-of-scope filter for bug bounty recon.

Default deny. An out_of_scope match always beats an in_scope match.
Reads hostnames or URLs one per line; writes the authorized ones.

    python scope_filter.py --scope scope.yaml --input subs.txt --output subs-inscope.txt
    python scope_filter.py --scope scope.yaml --check api.example.com

Rejected entries and the reason go to stderr and to <output>.rejected so the
operator can audit whether the filter is too broad or too narrow.
"""

import argparse
import ipaddress
import sys
from pathlib import Path
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:
    sys.exit("pyyaml required: pip install pyyaml")


def normalize(entry: str) -> str | None:
    """Reduce a line to a bare lowercase hostname, or None if unusable.

    Handles the forms that show up in real tool output and the ones that show
    up when someone is trying to smuggle an out-of-scope host past a filter:
    URLs, userinfo (@), ports, trailing dots, uppercase, unicode.
    """
    entry = entry.strip()
    if not entry or entry.startswith("#"):
        return None

    if "://" in entry:
        host = urlsplit(entry).hostname or ""
    else:
        # Strip userinfo before the last @ — "evil.com@target.com" style.
        if "@" in entry:
            entry = entry.rsplit("@", 1)[1]
        host = entry.split("/")[0].split("?")[0]
        # Strip port, but leave bracketed IPv6 alone.
        if not host.startswith("[") and ":" in host:
            host = host.rsplit(":", 1)[0]

    host = host.strip("[]").rstrip(".").lower()
    if not host:
        return None

    # Reject anything non-ASCII rather than trying to resolve homographs.
    # A punycode-encoded lookalike is not the host you think it is.
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        return None

    return host


def matches(host: str, pattern: str) -> bool:
    """Match a host against a scope pattern.

    '*.example.com' matches sub.example.com and deep.sub.example.com,
    and also bare example.com (programs almost always mean to include the apex).
    'api.example.com' matches only itself.
    """
    pattern = pattern.strip().rstrip(".").lower()
    if not pattern:
        return False

    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)

    return host == pattern


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Scope:
    def __init__(self, path: Path):
        cfg = yaml.safe_load(path.read_text()) or {}

        self.engagement = cfg.get("engagement_type", "bug_bounty")
        self.authorized_by = (cfg.get("authorized_by") or "").strip()
        if not self.authorized_by:
            sys.exit(
                f"{path}: 'authorized_by' is empty.\n"
                "Bug bounty: set it to the program page granting permission.\n"
                "Pentest:    set it to the signed SoW or authorization letter "
                "reference.\nNo testing runs without it."
            )

        if self.engagement == "pentest":
            missing = [k for k in ("testing_window", "emergency_contact")
                       if not cfg.get(k)]
            if missing:
                sys.exit(
                    f"{path}: pentest engagements require {', '.join(missing)}.\n"
                    "A contracted test needs a defined window and a named "
                    "contact before the first packet."
                )
            self._check_window(cfg["testing_window"], path)

        self.program = cfg.get("program", "unknown")
        self.in_scope = [p for p in (cfg.get("in_scope") or []) if p]
        self.out_of_scope = [p for p in (cfg.get("out_of_scope") or []) if p]
        self.allow_ips = bool(
            (cfg.get("rules_of_engagement") or {}).get("allow_bare_ips", False)
        )

        if not self.in_scope:
            sys.exit(f"{path}: 'in_scope' is empty — nothing would be authorized.")

    @staticmethod
    def _check_window(window: dict, path: Path) -> None:
        """Refuse to run outside the contracted testing window."""
        from datetime import date
        try:
            start = date.fromisoformat(str(window["start"]))
            end = date.fromisoformat(str(window["end"]))
        except (KeyError, ValueError):
            sys.exit(f"{path}: testing_window needs 'start' and 'end' as YYYY-MM-DD.")

        today = date.today()
        if today < start:
            sys.exit(f"Testing window opens {start}. Today is {today}. Not authorized yet.")
        if today > end:
            sys.exit(
                f"Testing window closed {end}. Today is {today}.\n"
                "Authorization has expired — get a written extension before resuming."
            )
        print(f"[scope] testing window {start} to {end}, day is valid", file=sys.stderr)

    def check(self, host: str) -> tuple[bool, str]:
        """Return (authorized, reason)."""
        if is_ip(host) and not self.allow_ips:
            return False, "bare IP (set allow_bare_ips if the program includes ranges)"

        for pattern in self.out_of_scope:
            if matches(host, pattern):
                return False, f"excluded by out_of_scope: {pattern}"

        for pattern in self.in_scope:
            if matches(host, pattern):
                return True, f"in_scope: {pattern}"

        return False, "no in_scope pattern matched (default deny)"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scope", required=True, type=Path)
    ap.add_argument("--input", type=Path, help="file of hosts/URLs, one per line")
    ap.add_argument("--output", type=Path, help="authorized hosts (default: stdout)")
    ap.add_argument("--check", help="test a single host and exit")
    args = ap.parse_args()

    scope = Scope(args.scope)

    if args.check:
        host = normalize(args.check)
        if host is None:
            print(f"REJECT  {args.check}  (unparseable or non-ASCII)")
            sys.exit(1)
        ok, reason = scope.check(host)
        print(f"{'ALLOW ' if ok else 'REJECT'}  {host}  ({reason})")
        sys.exit(0 if ok else 1)

    if not args.input:
        ap.error("--input or --check required")

    allowed: list[str] = []
    rejected: list[tuple[str, str]] = []
    seen: set[str] = set()

    for line in args.input.read_text(errors="replace").splitlines():
        host = normalize(line)
        if host is None:
            continue
        if host in seen:
            continue
        seen.add(host)

        ok, reason = scope.check(host)
        (allowed if ok else rejected).append(host if ok else (host, reason))

    if args.output:
        args.output.write_text("\n".join(allowed) + ("\n" if allowed else ""))
        audit = args.output.with_suffix(args.output.suffix + ".rejected")
        audit.write_text("".join(f"{h}\t{r}\n" for h, r in rejected))
    else:
        print("\n".join(allowed))

    print(
        f"[scope] {scope.engagement} program={scope.program} allowed={len(allowed)} "
        f"rejected={len(rejected)} unique={len(seen)}",
        file=sys.stderr,
    )
    if rejected:
        print(
            f"[scope] review rejections — an over-broad out_of_scope pattern "
            f"silently shrinks your attack surface",
            file=sys.stderr,
        )


if __name__ == "__main__":
    main()
