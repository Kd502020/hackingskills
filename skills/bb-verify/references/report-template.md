# Report template

Fill this in only after the human gate. Keep it short — a triager reads dozens a day and the reproduction steps are what they act on.

```markdown
## Summary

[One or two sentences: who can do what, to what, with what consequence. No adjectives, no "critical", no build-up.]

## Severity

CVSS 3.1: [vector string] ([score], [rating])

[One line naming the metric that drove the score, and why. If your score differs
from what an automated tool or the affected-asset criticality would suggest, say so here.]

## Affected

- Endpoint: [method + path]
- Asset: [host]
- Confirmed on: [date, and version if visible]

## Prerequisites

- Attacker: [persona — anonymous / authenticated user / admin]
- Access needed: [accounts, roles, tokens]
- Configuration: [default install, or the specific non-default setting required]

## Steps to reproduce

1. [Numbered, literal, copy-pasteable. Include full requests.]
2. [...]
3. [The step where the consequence is observable, and what to look for.]

Attached: `poc.sh` — standalone, takes the target as an argument, exits 0 on success.

## Evidence

[Request/response pairs showing the consequence. Redact any real user data —
show the shape, not the contents. Screenshots where the consequence is visual.]

## Impact

[What an attacker actually gets. Concrete and bounded — "read the email address
of any user by ID" not "complete compromise of user data". State the limits
honestly; a triager who finds the limit you didn't mention discounts everything
else you wrote.]

## Remediation

[One or two sentences. Optional, but it speeds up triage and reads as good faith.]
```

## Notes on writing it

**Reproduction steps are the report.** Everything else is context. If a triager can paste your steps and see the thing happen, you are most of the way to accepted. If they can't, nothing else in the report rescues it.

**Redact real data.** If the PoC touched a real user's record, show enough to prove access and no more. Most programs require you to stop at proof rather than extraction, and a report full of harvested PII is a policy violation regardless of how real the bug is.

**State the limits yourself.** "This requires the victim to have an active session" costs you nothing when you write it and costs you credibility when the triager finds it. Reports that pre-empt the obvious objection get triaged faster.

**Don't pad.** No background section on what IDOR is, no OWASP links, no threat-model essay. The person reading knows.

**One report per bug.** Two vulnerabilities in one submission usually get triaged as one, paid as one, and confuse the tracking. Chain them in a single report only when the chain is the finding — when neither half has impact alone.

## After submission

Record the outcome in `calibration.json` when it resolves — accepted, duplicate, informative, or N/A. The ledger is only useful if it reflects what actually happened, including the ones that didn't land.

## Contracted pentest variant

The finding structure above carries over. Four additions the client needs and a bounty triager doesn't:

**Artifacts created and removed.** Every marker directory, uploaded file, or test account, with its state. This section is why clients trust you with a second engagement.

```markdown
## Artifacts
- `/tmp/poc-kwame-20260808/` on app-01 — created, removed
- `poc-kwame-20260808.txt` uploaded to /media/ — created, REMOVED BY CLIENT REQUIRED (no delete permission)
- Test accounts a+bb@, b+bb@ — still active, remove at your discretion
```

**Retest hook.** State exactly what condition would close the finding, so the retest is a yes/no rather than an argument.

**Business context.** A client cares which of *their* processes is exposed, not the CWE. "A viewer-role user in any customer org can approve their own expense claims" beats "BFLA in the approvals endpoint."

**Aggregate view.** The engagement report also needs an executive summary, the coverage table from `coverage.md` showing what was tested and what wasn't, and the scope and window as tested. What you *didn't* cover is a required disclosure — a client who thinks a category was tested when it wasn't is worse off than one who knows the gap.

Severity discipline matters more here, not less. A bounty triager discounts an inflated report; a client acts on it and spends a sprint.
