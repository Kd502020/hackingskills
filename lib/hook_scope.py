#!/usr/bin/env python3
"""PreToolUse hook: refuse a shell command aimed outside the engagement scope.

The wrappers gate themselves, but an agent with broad shell access can always
reach for plain curl, or a scanner with a hostname on the end. This closes that
by putting the gate at the harness level instead of inside each tool — which is
what makes it safe to grant broad Bash permission for an unattended run.

Reads the hook payload on stdin, extracts every host the command would contact,
and denies the whole command if any of them fails scope_filter. Deny is a
decision the model cannot argue with; it is not advice in a prompt.

Fails open by design when there is no engagement in context — this hook is
installed per engagement and must not break ordinary shell use elsewhere.

Wire it up (bbhunt does this for you in .claude-settings.json):

    {"hooks": {"PreToolUse": [{"matcher": "Bash",
      "hooks": [{"type": "command",
                 "command": "python3 /path/to/lib/hook_scope.py"}]}]}}
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

URL = re.compile(r"https?://[^\s'\"|;)>`]+")
# Tools that take a bare hostname as an argument rather than a URL.
NET_TOOL = re.compile(
    r"\b(curl|wget|httpie|http|nc|ncat|netcat|openssl|nmap|masscan|naabu|dnsx|"
    r"subfinder|httpx|httprobe|katana|nuclei|ffuf|feroxbuster|gobuster|dirb|"
    r"dalfox|sqlmap|wpscan|nikto|whatweb|amass|assetfinder|waybackurls|gau|"
    r"gospider|hakrawler|subjs|mantra|trufflehog|arjun|x8|gowitness|tlsx|"
    r"cdncheck|asnmap|puredns|shuffledns|uncover|notify|"
    r"testssl\.sh|sslscan|dig|host|nslookup|ping|traceroute|ssh|telnet|ftp)\b")
HOSTISH = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\.?$", re.I)
# Hosts a shell command may legitimately reach that are not the target: the
# toolchain's own update and install endpoints.
INFRA = {"github.com", "raw.githubusercontent.com", "codeload.github.com",
         "objects.githubusercontent.com", "proxy.golang.org", "sum.golang.org",
         "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
         "go.dev", "golang.org", "storage.googleapis.com", "ghcr.io"}

# Third-party archives and certificate logs. Querying these is *reading about*
# the target, not sending traffic to it — the same act as WebFetch, which the
# skills already treat as unrestricted research. Keeping them out of the gate
# was costing the passive half of recon for no safety gain: an agent denied
# crt.sh does not stay in scope, it just enumerates less. Nothing here accepts
# a payload, so nothing here can be used to reach the target sideways.
PASSIVE_SOURCES = {
    "crt.sh", "web.archive.org", "archive.org", "index.commoncrawl.org",
    "urlscan.io", "otx.alienvault.com", "api.github.com", "gitlab.com",
    "api.hackertarget.com", "dns.bufferover.run", "tls.bufferover.run",
    "rapiddns.io", "www.virustotal.com", "api.securitytrails.com",
    "api.shodan.io", "search.censys.io", "api.fofa.info", "leakix.net",
    "jldc.me", "api.subdomain.center", "chaos-data.projectdiscovery.io",
    "dns.google", "cloudflare-dns.com", "publicsuffix.org",
    "hackerone.com", "bugcrowd.com", "api.intigriti.com",
}

# Flags no engagement authorizes, on tools that are otherwise fine to run.
# These live here rather than in the settings deny list because Bash permission
# patterns are prefix matches and cannot express "this tool, but not with that
# flag". Same reasoning as the scope gate: a deny the model cannot talk its way
# around beats a sentence in a prompt asking it not to.
DANGEROUS = [
    (re.compile(r"\bsqlmap\b.*--(os-shell|os-pwn|os-cmd|file-write|file-dest|"
                r"sql-shell|dump-all|all)\b"),
     "sqlmap OS/file/dump-all modes go past proof into command execution and "
     "bulk extraction of real user data. Prove the injection with --banner or "
     "a single --current-user and stop there."),
    (re.compile(r"\bnmap\b.*(-sS|-sF|-sX|-sN|--script[= ]\s*[\"']?(vuln|exploit|"
                r"brute|dos)\b)"),
     "raw-socket scan types need root, and the vuln/exploit/brute/dos NSE "
     "categories are active exploitation or volumetric. Use -sT with a named "
     "port list."),
    (re.compile(r"\b(ffuf|feroxbuster|gobuster|dirb)\b(?!.*(-rate|--rate|-p\b|"
                r"--delay))"),
     "content discovery without an explicit rate flag. Pass -rate at or below "
     "the engagement's rate_limit — one shared budget, and a wordlist is the "
     "fastest way to spend all of it."),
    (re.compile(r"\bnuclei\b(?=.*(?<![\w-])-(?:as|automatic-scan)\b)"),
     "nuclei -as fingerprints and fires the whole matching template set. Select "
     "templates by tag or severity so what you sent is reconstructable."),
    (re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(bash|sh|zsh)\b"),
     "piping a downloaded script straight into a shell. Fetch it, read it, then "
     "run it."),
]


def deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason}}))
    sys.exit(0)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0
    if payload.get("tool_name") != "Bash":
        return 0
    cmd = (payload.get("tool_input") or {}).get("command") or ""
    if not cmd.strip():
        return 0

    # Flag-level denies first, and outside the engagement check: these are
    # things no engagement authorizes, so "am I in an engagement" is not a
    # question worth asking before refusing them.
    for pattern, why in DANGEROUS:
        if pattern.search(cmd):
            deny(why)

    try:
        from net import find_root
        from scope_filter import Scope, normalize
        root = find_root()
        scope = Scope(root / "scope.yaml")
    except SystemExit:
        # scope.yaml itself is unusable (expired window, empty authorization).
        deny("scope.yaml will not load — authorization or testing window is not "
             "valid. Nothing runs until that is fixed; this is not something to "
             "work around.")
    except Exception:
        return 0  # not in an engagement: not this hook's business

    candidates: set[str] = set()
    for m in URL.finditer(cmd):
        h = normalize(m.group(0))
        if h:
            candidates.add(h)
    if NET_TOOL.search(cmd):
        for tok in re.split(r"[\s'\"=,]+", cmd):
            tok = tok.strip("()<>|;`$").rstrip("/")
            if tok.startswith("-") or "://" in tok or "/" in tok:
                continue
            if HOSTISH.match(tok):
                h = normalize(tok)
                if h:
                    candidates.add(h)

    bad = []
    for h in sorted(candidates):
        if h in INFRA or h in PASSIVE_SOURCES:
            continue  # toolchain infrastructure, and read-only OSINT sources
        if h.endswith(".oast.pro") or h.endswith(".oast.fun") \
                or h.endswith(".oastify.com") or h.endswith(".interact.sh"):
            continue  # our own callback listener
        ok, why = scope.check(h)
        if not ok:
            bad.append(f"{h} ({why})")

    if bad:
        deny("Out of scope for this engagement: " + "; ".join(bad) + ".\n"
             "The scope filter is the authority here, not the command. If this "
             "host should be in scope, that is a scope.yaml change with evidence "
             "from the program page — not a workaround. To read a third party's "
             "documentation or a CVE writeup, use WebFetch; testing traffic only "
             "ever goes to in-scope hosts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
