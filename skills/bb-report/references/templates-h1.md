# HackerOne report template

HackerOne has no VRT equivalent of its own — the CVSS vector string you provide *is* the severity claim, and triagers check it against the PoC directly. Get the vector right; there's no secondary rubric to fall back on if it's sloppy.

```markdown
## Summary
<One or two sentences: what's broken, concrete impact.>

## Severity
CVSS:3.1/<full vector string>
Score: <X.X> (<Critical/High/Medium/Low>)

## Steps To Reproduce
1. <Identity used, exact request/action>
2. <Next step>
3. <...>
4. Observe: <exact response/behavior that confirms the finding>

## Impact
<What a realistic attacker gains. State the exploitability verdict
(exploitable/constrained/theoretical) plainly if anything less than
fully exploitable.>

## Supporting Material
<Request/response captures, screenshots — your own test accounts only,
no real user data or identifiers.>

## Remediation Suggestion
<Specific to root cause, not generic.>
```

Notes specific to H1:

- Programs vary widely in how strictly they enforce their own scope and exclusion lists — re-confirm scope status in the report itself if there's any ambiguity, rather than assuming the triager will do that check for you.
- H1's own severity field (the Critical/High/Medium/Low dropdown at submission) should match the CVSS score you provide — a mismatch between the dropdown and the vector string in the body reads as sloppy even when the vector itself is correct.
