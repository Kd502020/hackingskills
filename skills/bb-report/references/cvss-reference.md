# CVSS quick reference — 3.1 and 4.0

## CVSS 3.1 metrics

**Base metrics:**

| Metric | Values |
|---|---|
| Attack Vector (AV) | Network (N) / Adjacent (A) / Local (L) / Physical (P) |
| Attack Complexity (AC) | Low (L) / High (H) |
| Privileges Required (PR) | None (N) / Low (L) / High (H) |
| User Interaction (UI) | None (N) / Required (R) |
| Scope (S) | Unchanged (U) / Changed (C) |
| Confidentiality (C) | None (N) / Low (L) / High (H) |
| Integrity (I) | None (N) / Low (L) / High (H) |
| Availability (A) | None (N) / Low (L) / High (H) |

**Scope** is the metric people get wrong most often: it's "Changed" only when the vulnerability in one security-authority-controlled component affects resources in a component governed by a *different* security authority (e.g. a web app vuln that lets you execute commands on the underlying host OS — app and OS are different authorities). Most web-app findings that stay within the app's own authority are Scope: Unchanged, even if they feel severe.

**Severity bands:** 0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical.

## CVSS 4.0 — what changed from 3.1

- **Scope is removed entirely**, replaced by two separate metric groups: **Vulnerable System** impact (VC/VI/VA) and **Subsequent System** impact (SC/SI/SA — confidentiality/integrity/availability of any other system affected as a consequence). This replaces the single Scope toggle with an explicit second impact triad — a 3.1-trained instinct for Scope doesn't map directly, so derive each independently from the actual PoC rather than translating Scope:Changed into "fill in Subsequent System the same way."
- **Attack Requirements (AT)** is a new metric, distinct from Attack Complexity — it captures preconditions in the target environment (race-condition timing windows, specific configuration states) separately from the complexity of the technique itself. A 3.1 vector that folded a precondition into "High" Attack Complexity should be re-examined under 4.0 to see if that precondition actually belongs in AT instead.
- **User Interaction (UI)** gains a **Passive/Active** split instead of a flat None/Required — Passive means the victim's ordinary use of the system is sufficient (viewing a page), Active means they must take a specific, unusual action (clicking a crafted link, running a specific command).

Getting 3.1 and 4.0 metrics conflated produces something that looks plausible to a quick read but is malformed — always state which version in the vector string prefix (`CVSS:3.1/` vs `CVSS:4.0/`) and keep the metric set internally consistent with that version.

## Severity decision guide

When a program's own severity rubric (VRT, custom table) diverges from the independently-derived CVSS score, state both rather than picking one — this is the self-assessment `bb-report`'s main skill file calls for, and it prevents the report from looking like it dodged a number the triager will compute anyway.

## Anti-inflation self-check

Before finalizing any vector, re-derive each metric from the PoC alone, one at a time, rather than starting from a target score and reverse-justifying metrics to reach it. `bb-verify` step 3's anti-anchoring discipline applies here with equal force — a vector assembled backward from a desired score is the single most common reason triagers downgrade severity.
