# Downgrade-counter negotiation

Distinct from `bb-verify`'s pre-submission adversarial review: this happens *after* submission, when a triager has actually pushed back. The adversarial review tries to catch problems before they're submitted; this table is for responding once a real triager has raised a real objection.

**The one rule above every script below: concede when the pushback is actually correct.** These responses exist for when the pushback is wrong, overly conservative, or missing context you have — not as a script to deploy reflexively against every objection regardless of merit.

| Triager objection | When it's actually correct (concede) | When it's not (respond) | Scripted response |
|---|---|---|---|
| "This is out of scope" | The asset genuinely isn't covered, or is explicitly excluded | Scope wording is ambiguous and your interpretation is reasonable, or the asset was added to scope after a recent update | "The scope page as of [date] lists [specific wording] — could you confirm whether [asset] falls under that, given [specific reasoning]? Happy to adjust if I've misread the scope." |
| "This is a duplicate" | A genuinely identical report exists and you can't show otherwise | The cited duplicate is a different root cause, different endpoint, or different impact that happens to share a surface-level description | "Could you share which report this duplicates? Based on [specific technical detail], this looks like a different root cause from [similar-sounding class] — happy to be wrong, but the mechanism here is [specifics]." |
| "This is informative / no impact" | The exploitability verdict really was theoretical and you flagged that already | The PoC clearly demonstrates exploitable impact and the triager may have missed a step | "To clarify the impact: step [N] in the PoC demonstrates [specific concrete outcome], reproducible as shown. Happy to provide a short screen recording if that would help confirm it." |
| "Severity is too high" | Your CVSS vector genuinely overstated a metric (e.g. claimed network attack vector for something requiring local access) | The triager's proposed severity misreads a specific metric | "Walking through the vector: [metric]=[value] because [specific reasoning tied to the PoC]. If I've mis-scored [specific metric], happy to correct — which part reads differently to you?" |
| "We can't reproduce this" | Reproduction genuinely depends on a condition you didn't state clearly | The steps as written are complete and accurate | "Sorry that didn't reproduce cleanly — here's a more explicit walkthrough: [restate every identity, header, and exact request]. Also happy to provide a short screen recording if that's faster to verify." |
| "This requires unrealistic conditions / low likelihood" | The attack genuinely needs a rare precondition and your verdict should already say 'constrained,' not 'exploitable' | The precondition is actually common in real deployments (a default config, a setting most customers never change) | "The condition required here ([specific precondition]) is the default/common configuration for [reason] — not an edge case. Happy to clarify if your environment differs." |

## General negotiation discipline

- Respond with specifics tied to the PoC, never with generic insistence ("I still think this is valid" with no new information adds nothing).
- One round of respectful pushback per objection is reasonable; repeatedly re-arguing the same point after a clear, substantive rejection reads as not taking triage feedback seriously and costs more goodwill than the point is worth.
- When conceding, concede cleanly — "you're right, this is [duplicate/scoped-out/lower severity than I claimed], thanks for catching it" costs nothing and preserves credibility for the next report.
