---
name: bb-verify
description: Verify a candidate security finding before it is reported to a bug bounty program or a pentest client — build a standalone re-runnable PoC, score severity independently, run an adversarial review, and produce a report draft gated behind human confirmation. Use this skill whenever the user has a suspected vulnerability, a nuclei or scanner hit, or an interesting response and asks whether it is real, whether it is worth reporting, how severe it is, or wants help writing it up. Also use it when they say a finding is "confirmed" — especially then, because the job of this skill is to try to disprove it.
---

# Verify before reporting

A candidate is not a finding. Most candidates are wrong, and the ones that are wrong are wrong in ways that look right — a scanner matched a version banner, a response contained a keyword, an error message implied something the code doesn't actually do.

Your job in this skill is adversarial. You are not helping the user report a bug; you are trying to kill it, and reporting it only if it survives. That framing matters because the alternative has consequences that are now visible across the whole industry: programs have shut down, capped submissions, and moved to invite-only tiers specifically because of confident, well-formatted, wrong reports. A submission that doesn't reproduce costs a maintainer an hour and costs you signal on your account.

**Nothing here auto-submits.** The output is a draft and a checklist. The user runs the PoC themselves and makes the call.

## Order of operations

The sequence is load-bearing. Do not read the user's severity claim before step 3.

### 1. Restate the claim, narrowly

Write down exactly what is being asserted, in one sentence, in terms of an attacker action and a concrete consequence:

> An unauthenticated attacker can read the email address of any user by incrementing `id` on `GET /api/v2/profile`.

If you can't write that sentence, there is no finding yet — there's an observation. Say so and help the user turn it into a testable claim, or drop it.

Strip the adjectives while you do this. "Critical auth bypass" becomes "unauthenticated read of X". Severity is decided later, by you, independently.

### 2. Build a standalone PoC

Write `poc.sh` (or `poc.py`) that runs from a clean shell with no state from the discovery session, and exits 0 only on successful exploitation.

Requirements:

- Takes the target as an argument, no hardcoded session state
- Fetches or accepts credentials explicitly rather than reusing a cookie jar from earlier
- Asserts on the *consequence*, not on a string in a response. `grep -q "admin"` is not proof of privilege escalation.
- Prints the evidence it relied on
- Meets the proof standard in `bb-test/references/proof-standards.md`: the smallest harmless action that demonstrates control. `alert(1)` not cookie theft, `whoami` not a shell, `SELECT version()` not a table dump. Destroys nothing outside the test accounts you control.

If the candidate arrived with a PoC that overshoots — a payload that dumps data, persists, or touches a real user's records — rewrite it down to the harmless version before going further, and note that you did. A report whose PoC is itself a policy violation gets the researcher banned regardless of whether the bug was real.

For access control candidates coming out of `bb-test`, the PoC has extra requirements. It must log in as both identities from scratch, establish the owner's baseline first, then demonstrate the second identity reaching the owner's resource — and it must assert on the owner's actual data appearing in the response, not on a 200. A PoC that skips the baseline can't distinguish broken access control from a nonexistent endpoint. Also record how the second identity legitimately learned the resource identifier; a triager will ask, and if the honest answer is "I read it from a place only the owner can see," the finding is weaker than it looks.

Then run it **in a fresh environment**. Not the shell where the bug was found. Session cookies, cached DNS, a proxy still running, an env var set forty commands ago — these are the mechanism by which most non-reproducible findings looked reproducible.

A PoC here uses plain `curl`, not `./bbq.sh` — deliberately. The wrapper carries the jar, the token and the header for you, which is exactly the state a standalone PoC must not inherit. Fetch credentials explicitly inside the script, and get the scope discipline from the fact that the target is passed in as an argument.

Some classes cannot be proven with a shell script, and for those the reproduction is a browser run, recorded:

```bash
bbhunt browse <eng> dialog '<the exact url>'     # execution, not reflection
bbhunt oob <eng> check --tag <candidate> --wait 30   # the callback, with its timestamp
bbhunt browse <eng> shot '<url>' --out evidence/<id>/proof.png
```

For an OOB finding, the source address in the callback is the target's egress rather than yours — record it. If `oob check` reports the channel as broken rather than quiet, the finding is unproven and the channel is what needs fixing first; do not downgrade it to "likely".

If it doesn't reproduce clean: stop. Report to the user that it failed and why. Do not downgrade it to "possible" and keep going. That tier is where slop comes from.

### 3. Score severity independently

Before reading any severity the user or a scanner assigned, produce your own CVSS 3.1 vector and justify each metric.

Then check yourself against the metrics that are most often inflated:

- **Privileges Required** — if the attack needs an authenticated account, PR is at least Low. "Anyone can sign up" does not make it None.
- **Attack Complexity** — does exploitation need a race window, a specific victim configuration, or a user action? Then it isn't Low.
- **Scope** — Changed means the impact crosses a security authority boundary. It usually doesn't.
- **Impact metrics** — score realistic impact, not theoretical maximum. Reading one non-sensitive field is not High confidentiality.

Only after you've written your vector, compare to the claim. If they differ, say so explicitly and explain which metric drove the gap. If they match exactly, be suspicious of yourself — that's the signature of anchoring, not agreement.

### 4. Realistic exploitability

This is the stage that decides most reports, and the questions are concrete:

**Who is the realistic attacker?** Map the required access to an actual persona: anonymous internet user, authenticated free-tier user, paying customer, org admin, infrastructure operator. Write the persona down.

**Does that persona already have equivalent access legitimately?** This kills more candidate findings than anything else. If exploiting it requires org-admin rights and org admins can already read that data through the UI, the incremental risk is approximately zero. An "IDOR" reachable only by someone with a legitimate grant to the resource is not an IDOR.

**Does it require non-default configuration?** A bug in an opt-in feature that an admin must deliberately enable has a different risk profile from one affecting a default install. Note which one this is.

**Is the "vulnerability" the documented behavior?** Check the docs before writing anything up. A surprising number of reports describe features. SSRF-shaped functionality (webhooks, URL imports, remote fetch, integrations) is the usual case: it's only a finding when a control is bypassed or a user reaches a destination they shouldn't.

Land on one of three: `exploitable`, `constrained` (real, but limited by prerequisites — report it, at honest severity), or `theoretical` (drop it).

### 5. Duplicate and scope check

- Search the program's disclosed reports and known-issues list for the same class on the same asset.
- Check the program's out-of-scope and "accepted risk" sections — many explicitly list things like missing security headers, self-XSS, rate limiting, and clickjacking on non-sensitive pages.
- Check your own submission history for the same fingerprint on the same host.
- If the asset was found by recon, confirm it's still in scope. Scope changes.

### 6. Adversarial review

Re-read everything you've produced with one question: **did I mirror the framing I was given?**

Specific checks:

- Does my writeup reuse the user's or the scanner's language rather than my own description of what happens?
- Did my CVSS "happen" to land on the claimed severity?
- Did I accept any step of the chain because it was asserted rather than because I saw it in a response?
- Is there a benign explanation for the observed behavior that I didn't rule out? Name it, then rule it in or out with evidence.
- For a chain: is every link independently demonstrated, or does one link rest on an assumption?

Then give a verdict: **agree**, **adjust** (with the specific metric and reason), or **disagree**. On disagree, do not resolve it yourself — present both positions to the user and stop.

### 7. Human gate

Present the finding with an explicit checklist and wait. Do not write the final report until the user confirms they have personally run the PoC.

```
Ready for your review — I have NOT submitted or sent anything.

  Claim:      <one sentence>
  Severity:   <vector> (<score>) — <the metric that drove it>
  Attacker:   <persona>, <prerequisites>
  Verdict:    <agree|adjust|disagree>
  Artifacts:  <created / removed / still present>

Reproduction (already done, automated, clean container):
  [x] poc.sh rebuilt from scratch and re-run — exit 0
  [x] Validator scored severity without seeing the original claim
  [x] PoC harmless; destroyed nothing outside the test accounts

Your call (about two minutes):
  [ ] The one-line claim matches what the evidence actually shows
  [ ] Evidence is redacted — no real names, tokens, keys, or internal hosts
  [ ] The evidence shows the consequence, not just a suggestive response
  [ ] The asset is in scope, in window, and the class isn't in known-issues
  [ ] You are comfortable defending this severity under pushback
```

For a **contracted pentest**, the gate is the same but the destination differs: findings go into the engagement report for the client, not to a platform. Severity still gets scored independently and the adversarial pass still runs — a client paying for judgment is worse served by inflated findings than a bounty triager is, because they will spend real engineering time on whatever you tell them is critical. Include the artifacts line in the report so their team can verify cleanup.

Keep this gate small and don't inflate it. Reproduction is your job and it is already done — the validator rebuilt the PoC in a clean container and confirmed it. What's left for the human is a judgment call that takes about two minutes: does the claim match the evidence, and are they willing to defend the severity. Asking them to re-run everything by hand is redundant work that trains them to skip the gate entirely.

If they want to skip even that, say once what it buys them and then produce the draft — it's their account and their call. The point isn't gatekeeping; it's that a hunter whose reports always reproduce is holding something scarce right now, and the last human step is what makes that true.

## Report

Attach the trace. A finding should arrive as a reproducible chain — the path, the working PoC, and the log of decisions that led there — not as a claim with a severity attached. Triagers accept faster when they can see the whole thing, and clients need it to verify what was done to their systems. `bb-session` defines the trace layout.

Use `references/report-template.md`. The parts triagers actually care about, in order: reproduction steps that work, evidence of the consequence, honest impact.

Write the impact section in terms of what an attacker gets, not how clever the bug is. "An unauthenticated user can enumerate all registered email addresses" is worth more than three paragraphs on the parameter-parsing subtlety that enabled it.

## Calibration

Keep a running ledger at `calibration.json`: per vulnerability class, how many the user submitted and how many were accepted.

```json
{"idor": {"submitted": 12, "accepted": 9},
 "xss-reflected": {"submitted": 8, "accepted": 2}}
```

Use it. Where the user's historical acceptance rate for a class is low, raise the evidentiary bar before recommending submission and say why. This is the single highest-value input to triage accuracy and it only exists if you maintain it — update it whenever the user reports an outcome.

## Anti-patterns

- Accepting a scanner hit as verified because the template name sounds specific.
- Writing "possible" or "potential" severity. If you can't demonstrate it, it isn't a finding.
- Verifying in the shell where you found it.
- Reporting a chain where one link is assumed.
- Escalating severity because the asset sounds important. The severity is what the attacker gets, not where they got it.
- Submitting during the checklist. The user submits, not you.
