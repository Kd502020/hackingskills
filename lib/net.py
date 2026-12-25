"""Shared network discipline for the autonomous tools.

Every tool that touches the target — the request helper, the browser driver,
the access-control matrix runner — goes through Guard. The gate, the rate
limit, and the trace are enforced here in one place rather than reimplemented
per engagement, which is how the hand-rolled per-engagement wrappers ended up
with subtly different scope allowlists.

Guard is deliberately not bypassable from a prompt: it reads scope.yaml,
delegates the in/out-of-scope decision to scope_filter.Scope, and raises.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from engagement import Engagement, PreconditionError  # noqa: E402
from scope_filter import Scope, normalize  # noqa: E402

UA_BASE = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


class ScopeError(Exception):
    """A host outside the authorized scope. Never catch this to continue."""


def find_root(name: str | None = None) -> Path:
    """Locate the engagement directory.

    Explicit name wins, then $BBHUNT_ENG, then the nearest ancestor of cwd
    holding a scope.yaml. The last one is what makes the tools work when the
    agent is running with cwd inside the engagement.
    """
    if name:
        p = Path(name)
        if (p / "scope.yaml").exists():
            return p.resolve()
        root = Path(os.environ.get("BBHUNT_HOME", HERE.parent / "engagements")) / name
        if (root / "scope.yaml").exists():
            return root.resolve()
        raise PreconditionError(f"no engagement '{name}' (no scope.yaml found)")

    if os.environ.get("BBHUNT_ENG"):
        return find_root(os.environ["BBHUNT_ENG"])

    for cand in [Path.cwd(), *Path.cwd().parents]:
        if (cand / "scope.yaml").exists():
            return cand.resolve()
    raise PreconditionError(
        "not inside an engagement directory and no --engagement given.\n"
        "  run from engagements/<name>/, pass the name, or set BBHUNT_ENG"
    )


@dataclass
class Guard:
    root: Path
    eng: Engagement
    scope: Scope
    run_dir: Path

    @classmethod
    def load(cls, name: str | None = None) -> "Guard":
        root = find_root(name)
        eng = Engagement.load(root)
        eng.check_authorization()          # raises: window, authorized_by, scope
        scope = Scope(root / "scope.yaml")  # raises: same, deterministically
        run_dir = root / "runs" / f"{date.today():%Y-%m-%d}"
        run_dir.mkdir(parents=True, exist_ok=True)
        for d in (".jars", ".secrets", "state", "evidence"):
            (root / d).mkdir(exist_ok=True)
        (root / ".secrets").chmod(0o700)
        return cls(root=root, eng=eng, scope=scope, run_dir=run_dir)

    # -- the gate ------------------------------------------------------

    def gate(self, url: str) -> str:
        """Return the host, or raise. Call before every single request."""
        host = normalize(url)
        if not host:
            raise ScopeError(f"unparseable target: {url!r}")
        ok, reason = self.scope.check(host)
        if not ok:
            raise ScopeError(f"SCOPE-BLOCK {host}: {reason}")
        return host

    def allows(self, url: str) -> bool:
        try:
            self.gate(url)
            return True
        except ScopeError:
            return False

    # -- the rate limit ------------------------------------------------

    @property
    def _lock(self) -> Path:
        return self.root / "state" / ".rate-lock"

    def throttle(self) -> None:
        """Block until the engagement's rate limit permits another request.

        One lock file shared by every tool — bbq.sh, the browser driver, the
        matrix runner — so the limit is per engagement and not per tool.
        """
        interval = 1.0 / max(1, self.eng.rate_limit)
        try:
            last = float(self._lock.read_text().strip())
        except (OSError, ValueError):
            last = 0.0
        wait = interval - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        self._lock.write_text(str(time.time()))

    # -- identity ------------------------------------------------------

    def jar(self, identity: str) -> Path:
        return self.root / ".jars" / f"{identity}.jar"

    def token_file(self, identity: str) -> Path:
        return self.root / ".secrets" / f"{identity}.token"

    def token(self, identity: str) -> str:
        p = self.token_file(identity)
        return p.read_text().strip() if p.exists() else ""

    def headers(self) -> dict[str, str]:
        h = {"User-Agent": self.user_agent}
        idh = self.eng.identifying_header
        if idh and ":" in idh:
            k, v = idh.split(":", 1)
            h[k.strip()] = v.strip()
        return h

    @property
    def user_agent(self) -> str:
        """UA carrying the researcher handle.

        Some programs require the contact address in the User-Agent rather
        than a custom header; roe.user_agent_contact covers that case.
        """
        base = (self.eng.roe.get("user_agent") or UA_BASE).strip()
        contact = (self.eng.roe.get("user_agent_contact")
                   or self.eng.roe.get("handle") or "")
        if "bugbounty" in base:
            return base
        return f"{base} (bugbounty {contact})" if contact else base

    # -- the trace -----------------------------------------------------

    def trace(self, record: dict) -> None:
        record.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        with (self.run_dir / "trace.jsonl").open("a") as f:
            f.write(json.dumps(record, default=str) + "\n")

    def note(self, text: str) -> None:
        """A line in decisions.md — reasoning, not commands."""
        with (self.run_dir / "decisions.md").open("a") as f:
            f.write(f"- `{datetime.now():%H:%M}` {text}\n")

    def count_requests(self) -> int:
        p = self.run_dir / "trace.jsonl"
        return sum(1 for _ in p.open()) if p.exists() else 0
