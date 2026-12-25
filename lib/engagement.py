"""Engagement configuration and preconditions.

The authorization gate lives here, in code, rather than in agent instructions.
An agent can be talked out of a rule in a prompt; it cannot be talked out of a
function that refuses to return.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pyyaml required:  pip install pyyaml")


class PreconditionError(Exception):
    """A condition that must hold before any packet is sent."""


@dataclass
class Identity:
    id: str
    role: str = "standard"
    tenant: str = ""
    email: str = ""
    password_env: str = ""
    root: Path | None = None

    @property
    def password(self) -> str | None:
        """Env var first, then .secrets/<id>.pass.

        The env var is the better place — it dies with the shell. The file
        exists because an unattended run that survives a restart cannot inherit
        an env var from a shell that is gone. Both are accepted, and the same
        two sources are read by authn.py; a password the login can use but the
        precondition gate cannot see would block authenticated mode over
        nothing.
        """
        env = self.password_env or f"BB_PASS_{self.id.upper()}"
        if os.environ.get(env):
            return os.environ[env]
        if self.root:
            f = self.root / ".secrets" / f"{self.id}.pass"
            if f.exists():
                return f.read_text().strip() or None
        return None

    @property
    def resolved(self) -> bool:
        return bool(self.password)

    @property
    def secret_source(self) -> str:
        env = self.password_env or f"BB_PASS_{self.id.upper()}"
        if os.environ.get(env):
            return "env"
        if self.root and (self.root / ".secrets" / f"{self.id}.pass").exists():
            return "file"
        return "—"


@dataclass
class Engagement:
    root: Path
    name: str
    engagement_type: str
    authorized_by: str
    targets: list[str] = field(default_factory=list)
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    roe: dict = field(default_factory=dict)
    window: dict = field(default_factory=dict)
    emergency_contact: str = ""
    identities: list[Identity] = field(default_factory=list)

    # -- loading -------------------------------------------------------

    @classmethod
    def load(cls, root: Path) -> "Engagement":
        scope_path = root / "scope.yaml"
        if not scope_path.exists():
            raise PreconditionError(
                f"No scope.yaml in {root}.\n"
                f"Run:  bbhunt init {root.name} --type <bug_bounty|pentest> ..."
            )
        cfg = yaml.safe_load(scope_path.read_text()) or {}

        idents = []
        ident_path = root / "identities.yaml"
        if ident_path.exists():
            idata = yaml.safe_load(ident_path.read_text()) or {}
            for entry in idata.get("identities", []) or []:
                login = entry.get("login", {}) or {}
                idents.append(
                    Identity(
                        id=entry.get("id", "?"),
                        role=entry.get("role", "standard"),
                        tenant=entry.get("tenant", ""),
                        email=login.get("email", ""),
                        password_env=login.get("password_env", ""),
                        root=root,
                    )
                )

        return cls(
            root=root,
            name=cfg.get("program", root.name),
            engagement_type=cfg.get("engagement_type", "bug_bounty"),
            authorized_by=(cfg.get("authorized_by") or "").strip(),
            targets=cfg.get("targets") or [],
            in_scope=[p for p in (cfg.get("in_scope") or []) if p],
            out_of_scope=[p for p in (cfg.get("out_of_scope") or []) if p],
            roe=cfg.get("rules_of_engagement") or {},
            window=cfg.get("testing_window") or {},
            emergency_contact=cfg.get("emergency_contact", ""),
            identities=idents,
        )

    # -- preconditions -------------------------------------------------

    def check_authorization(self) -> list[str]:
        """Hard gate. Raises rather than warns — nothing runs without this."""
        problems = []

        if not self.authorized_by:
            problems.append(
                "authorized_by is empty.\n"
                "  bug bounty: the program page granting permission\n"
                "  pentest:    the signed SoW or authorization letter reference"
            )
        if not self.in_scope:
            problems.append("in_scope is empty — nothing would be authorized.")

        if self.engagement_type == "pentest":
            if not self.emergency_contact:
                problems.append(
                    "pentest engagements require emergency_contact "
                    "(who to call when something breaks)."
                )
            if not self.window:
                problems.append(
                    "pentest engagements require testing_window {start, end}."
                )
            else:
                problems.extend(self._check_window())

        if problems:
            raise PreconditionError(
                "Authorization preconditions failed:\n\n  - "
                + "\n\n  - ".join(problems)
            )
        return []

    def _check_window(self) -> list[str]:
        try:
            start = date.fromisoformat(str(self.window["start"]))
            end = date.fromisoformat(str(self.window["end"]))
        except (KeyError, ValueError):
            return ["testing_window needs 'start' and 'end' as YYYY-MM-DD."]

        today = date.today()
        if today < start:
            return [f"Testing window opens {start}; today is {today}. Not yet authorized."]
        if today > end:
            return [
                f"Testing window closed {end}; today is {today}. "
                "Authorization has expired — get a written extension before resuming."
            ]
        return []

    def check_identities(self, mode: str) -> list[str]:
        """Authenticated mode needs two accounts. See bb-test for why."""
        if mode != "authenticated":
            return []

        problems = []
        resolved = [i for i in self.identities if i.resolved]

        if len(self.identities) < 2:
            problems.append(
                f"Authenticated testing needs at least 2 identities; found "
                f"{len(self.identities)}.\n"
                "    With one account, broken access control is unprovable, and the\n"
                "    only way to test it is against records belonging to real users.\n"
                "    Add a second:  bbhunt creds <engagement> --add user_b"
            )
        unresolved = [i.id for i in self.identities if not i.resolved]
        if unresolved:
            first = next(i for i in self.identities if not i.resolved)
            problems.append(
                f"No password for: {', '.join(unresolved)}.\n"
                f"    export {first.password_env or 'BB_PASS_' + first.id.upper()}=...\n"
                f"    or put it in .secrets/{first.id}.pass (chmod 600, gitignored)"
            )
        if len(resolved) >= 2:
            same_priv = {}
            for i in resolved:
                same_priv.setdefault((i.role, i.tenant), []).append(i.id)
            if not any(len(v) >= 2 for v in same_priv.values()):
                problems.append(
                    "No two identities share a role and tenant. Horizontal access\n"
                    "    control needs a same-privilege pair; add one or adjust roles."
                )
        return problems

    # -- derived -------------------------------------------------------

    @property
    def rate_limit(self) -> int:
        return int(self.roe.get("max_requests_per_second", 5))

    @property
    def identifying_header(self) -> str:
        return self.roe.get("identifying_header", "")

    @property
    def active_scanning_allowed(self) -> bool:
        return bool(self.roe.get("active_scanning_allowed", True))

    @property
    def marker(self) -> str:
        handle = self.roe.get("handle", "tester")
        return f"poc-{handle}-{date.today():%Y%m%d}"

    def summary(self) -> str:
        lines = [
            f"engagement    {self.name}  ({self.engagement_type})",
            f"authorized by {self.authorized_by}",
        ]
        if self.window:
            lines.append(f"window        {self.window.get('start')} to {self.window.get('end')}")
        if self.emergency_contact:
            lines.append(f"contact       {self.emergency_contact}")
        lines += [
            f"in scope      {', '.join(self.in_scope)}",
            f"out of scope  {', '.join(self.out_of_scope) or '(none listed)'}",
            f"rate limit    {self.rate_limit}/s",
            f"header        {self.identifying_header or '(none — consider setting one)'}",
            f"scanning      {'allowed' if self.active_scanning_allowed else 'NOT ALLOWED — passive only'}",
            f"identities    {len(self.identities)} "
            f"({sum(i.resolved for i in self.identities)} with passwords resolved)",
            f"artifact mark {self.marker}",
        ]
        return "\n".join("  " + ln for ln in lines)
