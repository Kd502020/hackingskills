# Bugcrowd report template

Bugcrowd uses its own Vulnerability Rating Taxonomy (VRT) — map the finding to a VRT category and cite it explicitly, alongside the independently-derived CVSS vector from `bb-verify`, not instead of it. Bugcrowd's priority scale is P1 (Critical) through P5 (informational), distinct from H1's Critical/High/Medium/Low — don't mix the scales.

```markdown
## Summary
<One or two sentences.>

## VRT Category
<Category and sub-category per Bugcrowd's published VRT>
Priority: P<1-4> (<Critical/High/Medium/Low>)

## Severity (CVSS)
CVSS:3.1/<full vector string>
Score: <X.X>

## Expected vs Actual
**Expected:** <what should have happened / what the access control
or business rule should have enforced>
**Actual:** <what actually happened — the gap>

## Steps To Reproduce
1. <...>

## Impact
<...>

## Remediation Suggestion
<...>
```

Notes specific to Bugcrowd:

- "Expected vs Actual" is a named, expected part of the format — triagers look for it specifically, and omitting it (even if the same information is present elsewhere) reads as an incomplete submission.
- VRT category mapping matters for triage speed — a report citing the wrong category, even with a correct writeup, often gets bounced back for reclassification before real review starts. Check the current published VRT rather than going from memory; categories get revised.
