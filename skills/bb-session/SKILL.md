---
name: bb-session
description: Manage a long autonomous security testing run — context hygiene, turn and spend budgets, reflection checkpoints, loop detection, escalation tiers, and a full auditable trace. Use this skill at the start of any unattended or multi-hour testing session, whenever a run is going in circles or burning budget without results, when something ambiguous comes up mid-run and it isn't clear whether to proceed or ask, or when the user asks how the agent should manage itself, when to stop, or what to escalate. Applies across bb-recon, bb-understand, bb-test, and bb-verify.
---

# Session discipline

The other skills say what to test. This one says how to run for four hours without going insane, burning the budget, or doing something that needed a human first.

Its pair is `bb-operate`: this skill decides *when to stop*, that one decides *what you can reach for without asking*. Read both before an unattended run. The failure they prevent is opposite in each direction — this one prevents a run that goes too far, that one prevents a run that stops every twenty minutes for permission it already has.

The patterns here are borrowed from systems that solved this in production — XBOW's coordinator/worker/validator split and full-trace requirement, BugBunny's escalation tiers, and published agent benchmark work on turn budgets and loop detection. They are not theoretical.

## Context hygiene: retire workers, keep the map

The single most important structural rule, and the least intuitive.

**Do not run a whole engagement in one accumulating context.** An agent that has been working a target for two hours has built a theory of that target, and if any early inference was wrong, everything after it is built on the error. Humans discard bad theories; agents keep reasoning from them. XBOW's answer is that attack agents are deliberately short-lived — spawned per hypothesis, retired when it resolves, specifically to avoid this.

So:

- **The coordinator holds durable state**: `app-model.md`, `coverage.md`, the surface map, hypotheses tried and ruled out, candidates found. This is a file on disk, not a conversation.
- **Each hypothesis gets a fresh working context.** Load only what that hypothesis needs from the durable state.
- **When the hypothesis resolves — proved, disproved, or budget-exhausted — write the outcome back to disk and throw the working context away.** Including, especially, the dead ends. "Ruled out: no SSTI, the report renderer is client-side" is valuable and belongs in the file.

The test for whether you've got this right: if the session died now, could a fresh agent pick up from the files alone? If the answer is no, too much is living in context.

## Budgets

Set these before starting and enforce them. From published benchmark work: turn budget matters more than people expect, and raising it from 20 to 40 moved several previously-failing cases into successes — so don't set it stingy. But unbounded is worse.

| Budget | Reasonable default | On breach |
|---|---|---|
| Turns per hypothesis | 40 | Write the outcome as unresolved, retire, move on |
| Requests to target | from `scope.yaml` rate × duration | Hard stop — this is a scope rule, not a preference |
| Spend | agreed up front | Hard stop, report what was covered |
| Wall clock | the session window | Stop, summarize, leave the state resumable |
| Testing window (pentest) | from the SoW | Hard stop, no exceptions, not even to finish a thread |

Track spend and request count continuously and surface them in the summary. A run that found nothing and cost $40 is useful information about the target.

## Reflection checkpoints

At **60% of the turn budget**, stop and write, explicitly:

- What have I confirmed?
- What have I ruled out, and on what evidence?
- What am I repeating?
- Is the remaining 40% better spent here or somewhere else?

This is a cheap intervention with a measurable effect in benchmark work. The failure it prevents is grinding: an agent that spends its last twenty turns re-sending variations of something that failed on turn eight, because nothing forced it to notice.

## Loop detection

Track action similarity. **Three consecutive near-identical attempts forces a strategy change** — not a nudge, a change. If the same endpoint, parameter, and payload shape have been tried three times with the same result, the hypothesis is wrong or the technique is wrong; trying it a fourth time is not a plan.

On trigger: state what's been tried, state why it isn't working, and either change the technique, change the target, or retire the hypothesis. Do not resume the same line.

## Escalation tiers

Adapted from BugBunny's model, where routine work proceeds under a veto window and consequential actions block on a named human. The equivalent here, since the human is not watching in real time:

**Tier 1 — proceed silently.** In scope, non-destructive, reversible, matches the plan. Reading, probing, the access control matrix against your own accounts, building PoCs, logging in as your own identities, generating their second factors, driving a browser, installing a tool you need, and reading anything on the public internet. Log it, don't narrate it.

Tier 1 is much wider than agents tend to assume, and treating it as narrow is the most expensive mistake available here — a run that asks permission for an authorized request has stopped working while looking busy. If it is in scope, non-destructive, and reversible, it is Tier 1 by definition. `bb-operate` has the tool-by-tool detail.

**Tier 2 — proceed, but record it prominently.** Anything that creates an artifact, writes to your own test accounts, or points a scanner or wordlist at the target. Do it, mark it with `poc-<handle>-<date>`, and put it in the summary so the human sees it without digging.

**Tier 3 — stop and ask.** Do not proceed on your own judgment:

- The only available proof would touch data outside the test accounts
- The path leaves scope, reaches a third party's infrastructure, or crosses into an asset you can't confirm is covered
- The testing window has closed or authorization is ambiguous
- A response contains what looks like real user data you didn't expect to reach
- A budget is exhausted and continuing would need more
- Something suggests **the target is already compromised** — someone else's webshell, unexplained admin accounts, indicators that aren't yours

That last one overrides everything. Stop testing entirely, preserve what you have, and escalate immediately — for a client, the emergency contact in the SoW, same day. Continuing to test a live compromise contaminates evidence and can make you look like the intruder.

Tier 3 means *stop and write the question*, not *pause and then decide anyway*.

## Trace

Every session writes a complete trace. XBOW's framing is worth adopting directly: every finding is a reproducible trace showing the chained path, the working exploit, and a full log of every decision — nothing hidden behind a severity score.

```
runs/<engagement>/<date>/
  trace.jsonl          # every command, response summary, and the reasoning for it
  decisions.md         # hypotheses formed, evidence, why each was retired
  coverage.md          # OWASP categories, tested / n-a with reason
  candidates.jsonl     # unverified observations
  artifacts.md         # everything created, and whether it was removed
  usage.json           # turns, requests, tokens, spend, wall clock
```

Two reasons this is not optional. On a client engagement it's what lets them verify what you did to their systems — and it's the difference between a professional deliverable and a list of assertions. On bounty work, a triager who can see the whole chain accepts faster.

Log the reasoning alongside the command, not just the command. "Tried `X` because the model says the tenant comes from a client-supplied header" is a trace. `curl ...` alone is a shell history.

## Signal discipline

BugBunny's third design principle is *shuts up when nothing meaningful is happening*, and it's the one most agent systems get wrong.

- Report findings, decisions, and blockers. Not progress.
- A session that found nothing gets a short summary: what was covered, what was ruled out, what's worth trying next time. Not an apology and not padding.
- Never present unverified observations as findings to make a run look productive. The `candidates.jsonl` file exists so that pressure has somewhere to go.
- If nothing needs the human, say so in one line and stop.

## Continuous mode

XBOW's model is re-testing every time the application changes, rather than as a point-in-time exercise. The equivalent here:

- `bb-recon` already diffs the surface. New assets and new endpoints are the highest-value input.
- Re-read the **changelog** each session. Recently shipped features have had the least testing by anyone, including the vendor.
- Re-check the **scope page** — scope expands, and new scope is where the unclaimed bugs are.
- Update `app-model.md` when the app changes. A stale model points at surface everyone has already picked over.
- Keep `coverage.md` across sessions so the fourth run doesn't re-test what the first one cleared.

For a pentest client this maps onto retest: the finding stays open until the stated close condition is met, and the retest is a yes/no against that condition.

## Anti-patterns

- One giant context for the whole engagement. It's how a wrong early inference becomes every subsequent conclusion.
- Unbounded runs. Set the budget, surface the spend.
- Grinding past the reflection checkpoint because the current thread feels close.
- Escalating a Tier 3 decision to yourself.
- Escalating a Tier 1 decision to the human. The mirror mistake, and more common in practice.
- Logging commands without reasoning. Reconstructing why is the expensive part later.
- Narrating Tier 1 work. Nobody wants a play-by-play of a port probe.
- Treating an expired session as a blocker. `./bbq.sh` re-authenticates and retries by itself; see `bb-operate`.
