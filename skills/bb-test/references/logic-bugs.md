# Business logic bugs

The highest-value category and the one automation cannot reach. Every request involved is well-formed, authenticated, and individually legitimate — no payload, no malformed input, nothing a signature matches. The bug is the *order*, the *value*, the *timing*, or the *combination*. Scanners find none of it, which is why it's still there on targets everyone else has picked over.

You cannot find these without `app-model.md`. This file assumes you have one.

Contents:

- [The core method](#the-core-method)
- [1. State machine violations](#1-state-machine-violations)
- [2. Quantity, price, and currency](#2-quantity-price-and-currency)
- [3. Race conditions](#3-race-conditions)
- [4. Quota, limit, and trial abuse](#4-quota-limit-and-trial-abuse)
- [5. Identity and relationship logic](#5-identity-and-relationship-logic)
- [6. Time logic](#6-time-logic)
- [7. Cross-feature interaction](#7-cross-feature-interaction)
- [8. Failure-path logic](#8-failure-path-logic)
- [Proving harmlessly](#proving-harmlessly)
- [Severity and reporting](#severity-and-reporting)

## The core method

Three questions generate most logic bugs. Ask them against the model, not against the app.

**1. What does the application assume I can't do?**

Every business rule in the documentation is a testable assertion. "Only the account owner can transfer billing." "A refund can only be issued once." "Trial accounts are limited to three projects." Each of those is a sentence someone wrote and someone else had to implement — and the gap between those two people is where the bug lives. Extract the rules from the docs into a list. That list is your test plan.

**2. What's the path the developer had in mind, and what's every other path?**

Draw the intended flow. Then test every edge that *isn't* in the diagram: skipping a node, going backwards, entering twice, entering from an unexpected state, doing two transitions concurrently.

**3. How many ways can I reach the same data or the same effect?**

View, search, export, print, API, mobile endpoint, webhook, notification email, audit log, aggregate report, older API version. Each is a separate code path, and permission checks get applied to the one the designer was thinking about. This is the single highest-yield question in this file and the source of section 7.

## 1. State machine violations

Take each flow from `app-model.md` and attack the transitions.

| Attack | Question |
|---|---|
| Skip | Can I POST directly to the final step without completing the earlier ones? |
| Reorder | Does step 3 before step 2 work, and does it leave a state the app doesn't expect? |
| Re-enter terminal | Refund a refunded order. Redeem a spent coupon. Reuse a consumed invite. Cancel a cancelled subscription. |
| Reverse | Un-cancel. Un-ship. Move back from approved to draft and edit, then rely on the earlier approval. |
| Abandon and resume | Start a flow, modify state elsewhere, resume. Does the flow re-validate or trust what it captured at step 1? |
| Duplicate entry | Two parallel instances of the same flow for the same object. |

The richest of these is **abandon-and-resume**: multi-step flows commonly validate at the start and act at the end, and anything you change in between is not re-checked. Checkout that priced the cart at step 1 and charges at step 4 is the classic shape.

## 2. Quantity, price, and currency

Anywhere the client sends a number, test the boundary set: negative, zero, decimal, very large, very small, string-in-a-number-field, scientific notation, leading zeros.

- **Negative quantities** — does a negative line item subtract from the total? Historically this is the single most repeated logic bug in commerce apps.
- **Decimal precision** — does `0.001` round to zero on charge but count as non-zero on credit? Does the app hold money in floats?
- **Integer overflow** — does a very large quantity wrap?
- **Client-supplied price** — is the amount, the currency, the discount, or the tax taken from the request rather than looked up server-side? Check the mobile API too; it's frequently older and more trusting.
- **Currency substitution** — pay in a weak currency, receive value in a strong one, where the conversion happens on one side only.
- **Discount stacking** — two codes, a code plus a promotion, a code applied twice, a code applied after the total is computed.

## 3. Race conditions

Any limited resource is a candidate: coupon redemption, account balance, seat allocation, invitation acceptance, one-time tokens, quota counters, stock.

The shape is always the same — the check and the use are not atomic, so N simultaneous requests all pass the check. The window is usually under a millisecond, which is why a loop around `./bbq.sh` never finds one: requests sent a fifth of a second apart are serialised by arrival, and the limit holds.

```bash
bbhunt race <eng> user_a --url 'https://app/api/coupon/redeem' \
    -X POST -d '{"code":"WELCOME10"}' --count 20 --baseline
```

That opens 20 connections, writes all but the last byte of each, waits for every one to be primed, and then releases the final bytes together — so the target's parsers finish at the same instant regardless of how uneven the network path was. `--baseline` sends one request alone first, so you know what a normal single response looks like before reading the group.

It groups the responses and gives a verdict: `RACE` when more than one succeeded, `HOLDS` when exactly one did. `--expect-unique` inverts it for endpoints that should never return the same value twice — a token minter, a reference-number generator, an idempotency key.

**Keep concurrency minimal.** The default is 20 and the tool refuses above 50. A limit that survives 50 simultaneous attempts is not losing a race, and past that it stops being a race test and becomes a load test, which no engagement here authorizes. And run it against your own resources — your own coupon, your own balance, your own invitation.

**Re-run before reporting.** A single burst can win by luck, and the first thing triage asks is whether it reproduces. Two clean runs, then report.

Worth racing beyond the obvious counters: state transitions (approve and cancel simultaneously), two different endpoints mutating the same object, a withdrawal against a balance while a second request tops it up, and any "one per account" gate reached by two accounts in the same organisation.

## 4. Quota, limit, and trial abuse

- Does downgrading and re-upgrading reset a counter?
- Does leaving and rejoining an organization reset per-user limits?
- Does a bulk endpoint count as one operation against a limit meant to be per-item?
- Can a trial be restarted by changing email, changing org, or deleting and recreating?
- Are limits enforced server-side, or is the UI just hiding the button?
- Does the limit apply to the API as well as the web app?

## 5. Identity and relationship logic

Access control with the org chart as the attack surface. Overlaps with A01 but the bugs are logical rather than missing checks.

- **Self-approval** — can the same identity create a request and approve it, where the roles were meant to be separate?
- **Invite escalation** — can a member send an invite granting a role higher than their own? Can they invite themselves to another org?
- **Ownership transfer** — transfer, then does the old owner keep something? Transfer to a user who then leaves?
- **Last admin** — can the only admin be removed, orphaning the org? Can a member remove an admin?
- **Group membership** — does adding yourself to a group grant permissions the direct check would deny?
- **Impersonation** — if support impersonation exists, what does it not log, and can an impersonated session do things the real user couldn't?
- **Referral and loyalty** — self-referral, cyclic referral between two accounts you own, referral credit surviving a chargeback or refund.

## 6. Time logic

- Is expiry checked server-side, or only rendered in the UI?
- Does a token, invite, or session with a past expiry still work?
- Can a scheduled action be created in the past, or edited after it fires?
- Do timezone differences let something be valid twice, or valid before it should be?
- Does a subscription cancelled mid-period keep access it shouldn't, or lose access it paid for?
- Does backdating a record change what it's allowed to affect?

## 7. Cross-feature interaction

**The ones nobody finds.** Feature A upholds a rule; feature B was written by a different team a year later and doesn't know the rule exists.

Concretely: for a piece of data your role isn't supposed to see, enumerate every feature that touches it and try each one.

- **Export and print** — CSV, PDF, and report generators routinely skip the field-level filtering the detail view applies.
- **Search and aggregate** — the detail endpoint filters by ownership; the search index doesn't. Counts, totals, and analytics leak the existence and shape of records you can't open.
- **Notification and email** — the digest email includes a field the UI redacts.
- **Webhooks** — outbound payloads are often the full object, unfiltered, delivered to a URL a lower-privileged user configured.
- **Older API versions** — `/api/v1` still live and missing a check `/api/v2` added.
- **Mobile endpoints** — different code path, often more trusting, sometimes years behind.
- **Undo and version history** — can you read a previous revision containing data since redacted? Can you restore an object you weren't allowed to delete?
- **Bulk operations** — per-item permission checked individually but not in the batch handler.

For each object type in your model, walk the list. This is mechanical and it is where the good findings are.

## 8. Failure-path logic

Ties into A10. When something errors, does the application **fail open**?

- If the permission service is slow or errors, is the request allowed or denied?
- Does a validation exception skip the remaining validation?
- Does a partially-failed multi-step operation leave a usable half-state — payment not taken but order created, or the reverse?
- Does an error response leak a different amount of information than a denial, letting you enumerate?
- Do retries re-apply an effect that should be idempotent?

The valuable shape is "the error path enforces less than the happy path." That's a real finding and not a DoS. Getting there means malformed *structure*, not volume.

## Proving harmlessly

Logic bugs are the easiest place to overshoot, because the proof is often the exploit. Follow `proof-standards.md`, and specifically:

- **Use your own accounts and your own money.** Prove double-refund on your own order. Prove coupon reuse on your own cart. Prove the race against your own balance.
- **One iteration, not a loop.** Demonstrating a coupon can be redeemed twice is the finding. Redeeming it four hundred times is fraud.
- **Stop before the value transfers where you can.** If the proof would move real money, look for the earlier observable: the API returning success, the balance field incrementing, the state changing. Say in the report that you stopped short deliberately.
- **Reverse what you can.** Cancel the order, return the credit, note it in the artifacts section.
- **If the only proof is genuinely destructive and the object isn't yours — escalate, don't proceed.** That's a Tier 3 in `bb-session`.

## Severity and reporting

Logic bugs score on business impact rather than CWE, and the impact is usually concrete: money, data, or a control someone relies on. That's an advantage — "a customer can obtain unlimited store credit" needs no explanation.

But they're rejected more often than injection bugs, for one specific reason: **the triager doesn't know the intended rule.** A report that just shows a sequence of 200 responses reads like normal usage. So structure it:

1. **State the intended rule, and cite where it's documented.** "Per the help centre, a refund can only be issued once per order."
2. **Show the violation against that rule**, with the sequence.
3. **State the impact in business terms**, bounded honestly. "Unlimited credit" if it's unlimited; "one extra refund per order" if that's the actual limit.

Step 1 is the one people skip and it's the one that gets these accepted. If you can't find the rule documented anywhere, say so — an undocumented boundary is a weaker report and worth knowing before you send it, not after.

For a pentest client, logic bugs are usually the findings they value most, because they're the ones their own scanners and previous vendors missed. Lead with them.
