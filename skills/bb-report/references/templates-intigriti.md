# Intigriti report template

Intigriti strongly prefers a short screen recording (Loom or equivalent) over static screenshots for anything involving a multi-step flow — a triager reviewing a video confirms a finding faster than reconstructing it from a screenshot sequence, and submissions with video reportedly move through triage faster. Record one whenever the PoC involves more than a single request/response pair.

Intigriti's severity scale includes an **"Exceptional"** tier above Critical, for findings with the most severe possible real-world impact (full infrastructure compromise, mass PII exposure at scale) — don't default to Critical as the ceiling when a finding genuinely qualifies higher.

Intigriti has also been moving toward **CVSS 4.0** faster than most other platforms — check the program's current stated scoring standard before defaulting to 3.1; citing the wrong version's vector format is an easy, avoidable error here specifically.

```markdown
## Summary
<One or two sentences.>

## Severity
CVSS:<3.1 or 4.0 — confirm which the program uses>/<full vector string>
Score: <X.X> (<Low/Medium/High/Critical/Exceptional>)

## Proof of Concept
<Video link (Loom/equivalent) for multi-step flows. Static
screenshots acceptable only for single-request findings.>

## Steps To Reproduce
1. <...>

## Impact
<...>

## Remediation Suggestion
<...>
```

Notes specific to Intigriti:

- Safe harbor is actively enforced on Intigriti — testing strictly within the stated scope and rules of engagement is both expected and protected; this is a program-structural fact worth knowing, not a reason to relax `scope.yaml`'s own discipline.
