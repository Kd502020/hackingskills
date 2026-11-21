---
name: bb-report
description: Turn a bb-verify-confirmed finding into a submission the platform or client will actually accept — HackerOne, Bugcrowd, or Intigriti formatting, an independent CVSS 3.1/4.0 reference, and scripted responses for the downgrade negotiation that happens after a triager pushes back. Use once a finding has cleared bb-verify's human gate and is ready to go out the door, or whenever a triager has responded and the user wants help deciding whether to concede or push back. Does not re-verify anything — that already happened, and arguing with a correct downgrade is the fastest way to burn a program relationship.
---

# Report

`bb-verify` already did the hard part: it tried to kill the finding, scored it independently, and gated it behind a human who ran the PoC. `report/FINDINGS.md` and `bb-verify/references/report-template.md` already produce a submission-ready draft. This skill is what happens on either side of that moment — formatting it for the specific platform, and handling what the triager says back.

Don't re-derive severity here. If you're questioning the CVSS vector again, that's `bb-verify` step 3, not this skill.

## Platform formatting

The draft from `bb-verify` is platform-agnostic. Each platform reads slightly differently, and a submission that ignores the convention gets triaged slower — not rejected, but slower triage on this report is a cost on every report after it too.

| Platform | Reference | What's different |
|---|---|---|
| HackerOne | `references/templates-h1.md` | No VRT. The CVSS vector string *is* the severity claim — a triager checks it against the PoC directly, so get the vector right, there's no fallback rubric. |
| Bugcrowd | `references/templates-bugcrowd.md` | VRT category + P1–P4, and an explicit "Expected vs Actual" section triagers look for by name. |
| Intigriti | `references/templates-intigriti.md` | Prefers a short screen recording over screenshots for anything multi-step. Has an "Exceptional" tier above Critical. Moving to CVSS 4.0 faster than the others — confirm which version the program states before assuming 3.1. |

For a contracted pentest, skip all of this — `bb-verify`'s contracted-pentest variant already covers what the client needs (artifacts, retest hook, business framing, aggregate coverage), and there's no platform to format for.

## CVSS reference

`references/cvss-reference.md` has the full 3.1 metric table and what actually changed in 4.0 — Scope is gone, replaced by separate Vulnerable System / Subsequent System impact groups; Attack Requirements is new and distinct from Attack Complexity; User Interaction splits into Passive/Active. Pull this up when a program's severity table and your independently-derived vector disagree and you need to show your work, or when a program specifies 4.0 and the 3.1 habits don't transfer cleanly.

## The downgrade negotiation

Distinct from `bb-verify`'s adversarial review. That happened before submission, against yourself. This happens after, against an actual triager who pushed back.

`references/downgrade-counters.md` has a scripted response for each of the six standard objections — out of scope, duplicate, informative, severity too high, can't reproduce, unrealistic conditions. One rule matters more than any script: **concede when the pushback is correct.** A triager who's right about a duplicate or a scope exclusion deserves a clean "you're right, thanks" — arguing a correct downgrade costs more credibility on the next ten reports than this one downgrade is worth. The scripts are for when the pushback is wrong or missing context you have, not a template to deploy reflexively.

One round of substantive pushback per objection is reasonable. Repeating the same point after a clear rejection reads as not listening, not as persistence.

## Anti-patterns

- Re-scoring severity here instead of trusting `bb-verify`'s independent derivation.
- Freehanding a platform's structure instead of using its template.
- Arguing a downgrade that's actually correct.
- Treating this skill as where verification happens. It doesn't — if something here makes you want to re-check exploitability, that's a sign the finding shouldn't have cleared `bb-verify` yet.
