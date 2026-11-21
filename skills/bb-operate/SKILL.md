---
name: bb-operate
description: Operate the engagement toolchain without a human in the loop — the scope-gated request helper, declarative logins with locally generated second factors, a real browser for SPA route discovery and DOM proof, an out-of-band callback channel for blind classes, the mechanical access-control matrix, and continuous re-recon. Use this skill at the start of any unattended run, whenever a session expires, a login blocks, a payload needs a real DOM, a blind class needs a callback, a WAF starts answering 403, a tool is missing, or the agent is about to ask a human for something it is already authorized to do. Read it alongside bb-session; that one is discipline, this one is capability.
---

# Operate

`bb-session` decides how long to run and when to stop. This decides what you can
reach for and — the part that actually determines whether a four-hour unattended
run produces anything — what you settle yourself instead of asking.

The rule for the whole skill: **if it is in scope, non-destructive, and
reversible, it is yours.** You already have authorization; a request for
permission to use it is a request to stop working. The five things that stop a
run are in `bb-session` under Tier 3, and they are the *only* five.

## The toolchain

Everything that touches the target goes through one of these. They share the
scope gate, the rate limit from `scope.yaml`, one lock file so the limit is per
engagement rather than per tool, the identifying header, and one trace.

| Need | Command |
|---|---|
| A request as a given identity | `./bbq.sh <identity\|anon> [curl args] <url>` |
| Every session live | `bbhunt login <eng> --all` |
| What am I resuming from | `bbhunt session <eng>` |
| The SPA's real API routes | `bbhunt browse <eng> routes /app /settings /billing` |
| Did that payload execute | `bbhunt browse <eng> dialog '<url with payload>'` |
| A login curl cannot replay | `bbhunt browse <eng> login <identity>` |
| Blind SSRF, XXE, blind SQLi | `bbhunt oob <eng> start` → `payload --tag c-14` → `check --tag c-14` |
| The access-control matrix | `bbhunt matrix <eng> probe --owner user_a --as user_b,anon --request "GET /api/v1/documents/7f3a" --owner-data "<string only the owner sees>"` |
| The endpoints only the bundle knows | `bbhunt js <eng>` |
| A schema, if one is exposed | `bbhunt api <eng>` |
| Parameters nobody documented | `bbhunt params <eng> --url '<endpoint>'` |
| Paths nothing links to | `bbhunt content <eng> --url '<host>/' --ext json,bak` |
| Dangling DNS | `bbhunt takeover <eng> --check-http` |
| Is this limit atomic | `bbhunt race <eng> user_a --url '<url>' -X POST -d '<body>' --baseline` |
| What changed since last time | `bbhunt watch <eng>` |

Full flags in `references/tooling.md`. Read it once, at the start.

The five discovery commands go through the same gated request path as `./bbq.sh`, which is why they are slower than the equivalent standalone tool and why their traffic is in the trace. That trade is deliberate. When you want raw speed and are willing to account for it separately, `ffuf`, `arjun`, `dalfox`, `nuclei` and the rest are installed and pre-approved — but they are a second request path, so they do not share the rate limit, and a wordlist through one of them is a scanner running under whatever the program says about automated scanning.

`bbhunt api` first, always. A schema — OpenAPI, GraphQL introspection, an actuator mapping — is the app model written by the developers, complete and free, and it changes what every later command is pointed at.

Do not hand-roll a request wrapper. Every engagement that has done so ended up
with a scope allowlist that drifted from `scope.yaml`, which is the one file
that decides what is authorized.

## Sessions, and the second factor

A login is not a checkpoint you need a human for. Write the flow once into
`identities.yaml` under the identity's `login:` key — url, method, fields, where
the token comes out, and a `verify` url that proves who the server thinks you
are — and `bbhunt login` replays it whenever you need it. The recipe format is
in the header of `lib/authn.py`.

Second factors are the same. These are accounts you own, so their TOTP seeds sit
in `.secrets/<identity>.totp` next to their passwords and a code is generated at
the instant of the request. That is the same act as opening your own
authenticator app, and it is the difference between a run that stalls every
twenty minutes and one that doesn't.

**A 401 mid-run is not a blocker.** `./bbq.sh` notices, re-runs the recipe, and
retries the request once, by itself. If that fails it says so and exits 67 —
then the recipe is wrong, which is a thing to fix rather than a thing to ask
about. Before a long batch, `bbhunt login <eng> --ensure` verifies rather than
blindly re-authenticating, so you don't burn requests on logins you didn't need.

Keep the jars separate — the tools do this for you, one per identity. A
cross-contaminated jar is the single most common cause of an access-control
finding that evaporates on re-test.

### When a login genuinely cannot be replayed

Some flows can't be reproduced with curl: an SSO redirect chain, a nonce
computed in JavaScript, a device-confirmation step, or a CAPTCHA on the login
form. Set `method: browser` and run `bbhunt browse <eng> login <identity>`. It
opens a visible window, fills what it can, and then waits for you to clear
whatever is left — you satisfy the gate yourself, for your own account, in your
own browser. It then exports the cookies to the identity's jar and any bearer
token out of `localStorage`, and the profile under `.browser/<identity>/`
persists, so this is asked once and usually never again.

**Do not attempt to defeat an anti-automation control.** No solver services, no
OCR pipelines, no scripted evasion of a bot check. Three reasons, in order of
how much they should matter to you: it is outside every program's rules of
engagement and gets researchers banned; the capability is indistinguishable from
the tooling used for credential stuffing, which is why the deny list in
`.claude-settings.json` names those services; and it is unnecessary, because the
gate is at the door and you only need to walk through it once. If a CAPTCHA is
blocking something other than your own login — a password reset you're testing,
a rate-limited endpoint — then *the control is the thing you're testing*, and a
bypass you find is a finding to report, not a tool to build.

## Reading the internet

Research and test traffic are different activities with different rules.

**Research is unrestricted and you should use much more of it than feels
necessary.** The product's documentation, developer portal, API reference,
changelog, pricing page, status page history, the company's GitHub org, their
SDKs and Postman collections, job listings naming the stack, engineering blog
posts, disclosed reports on the program, CVE writeups for the versions you
fingerprinted, PortSwigger and HackerOne writeups for the class you're working.
`WebFetch` and `WebSearch` for all of it, and no permission needed for any of
it. The changelog and the API reference are the two highest-value documents in
an engagement and they're both free.

**Test traffic goes only to in-scope hosts**, and that is enforced rather than
trusted: a `PreToolUse` hook extracts every host from every shell command and
denies the command if any of them fails the scope filter. If you get that denial,
the answer is never a workaround — either the host belongs in `scope.yaml` with
evidence from the program page, or you were about to leave scope. To read a
third party's documentation, use `WebFetch`; that is not testing traffic.

## When something breaks, fix it

Diagnose and continue. None of these are questions for a human.

**403 on payloads but 200 on the same request clean** — a WAF, not a fix. Try
the encodings in PayloadsAllTheThings for the class, then a different parameter
position, then a different content type. Three attempts, then record
`blocked-by-waf` in the candidate and move on; the bug may still be there and
the note is what lets you come back to it. For the fuller bypass ladder —
vendor fingerprinting, header/path/method/encoding tricks, sqlmap tamper
scripts for WAF'd SQLi specifically — see `references/bypass-techniques.md`
before burning your three attempts on guesses.

**429, or responses slowing down** — you are at the target's limit even if
you're under the engagement's. Drop the rate in `scope.yaml`, don't route
around it. A program that rate-limits you is telling you something politely.

**A tool is missing** — install it. `go install`, `pip3 install`,
`brew install`, `python3 -m playwright install chromium`. Pre-approved.

**The browser won't start** — check `find_chrome()` found something. Install
Chromium via playwright. If it still fails, say what you lost (SPA routes, DOM
confirmation) rather than silently testing less.

**Nothing on the OOB channel after 30s** — egress is probably filtered. Try the
DNS-only payload, then a timing or error-differential signal. Then record it as
unconfirmed and move on, because "theoretical SSRF, no callback" is exactly what
`bb-verify` discards, and you should discard it first.

**The matrix says "no baseline"** — the owner can't reach the resource either,
so every other identity's response means nothing. Create a resource as the owner
and take the id from that response. Do not test against an id you didn't create.

**A response held real user data you didn't expect** — that one is Tier 3. Stop,
preserve it, write the question. It is not a bug to chase harder.

## Resumability

Write to disk continuously, not at the end. The test is in `bb-session`: if the
session died right now, could a fresh agent continue from the files alone?

Per hypothesis, the moment it resolves — proved, disproved, or out of budget —
write the outcome and drop the working context. Dead ends belong in the file
too: "ruled out SSTI, the renderer is client-side" is worth as much as a
candidate and stops the next session re-testing it.

The durable state is `app-model.md`, `coverage.md`, `candidates.jsonl`,
`surface.json`, `runs/<date>/{trace.jsonl,decisions.md}`. The tools maintain the
trace and the candidate file themselves; you maintain the model and the coverage
table.

## Continuous mode

An engagement is not a one-shot. `bbhunt watch <eng>` re-runs recon and reports
the delta; run it on a cron and treat new hosts and new endpoints as the highest
priority input, because a host that appeared yesterday has not been picked over
and a six-month-old one has. Re-read the changelog every session for the same
reason. Keep `coverage.md` across sessions so the fourth run doesn't re-test what
the first one cleared.

`bbhunt auto <eng>` is the whole loop rather than just the recon half: it re-runs
recon on a schedule, picks what the next cycle is for by reading the files, and
starts a **fresh agent process** for each cycle.

If you are reading this inside one of those cycles, three things follow.

**You inherit files, not reasoning.** The previous cycle's conclusions reached
you only through `app-model.md`, `coverage.md`, `candidates.jsonl` and
`report/FINDINGS.md`. That is deliberate — it is the context-hygiene rule in
`bb-session` made structural, so a wrong inference in cycle 3 dies with cycle 3.
It also means anything you leave out of those files is gone. Write as you go.

**Your cycle has a turn budget and the process ends when it runs out**, finished
or not. Resolve hypotheses to disk one at a time rather than holding several
open.

**Closing candidates outranks finding new ones.** The loop routes to the verify
phase whenever three or more are open, because a backlog of unverified
observations is the failure mode of every autonomous scanner ever built. When
you resolve one, set `"status": "verified"` or `"false-positive"` on its record
so the next cycle can see it is closed.

Tier 3 has a different shape here: there is no operator to interrupt, so write
`ESCALATION.md` in the engagement directory. Creating that file ends the current
run and every scheduled cycle after it. It is the stop button and it is yours to
press — for anything in the Tier 3 list, and for nothing else.

## Anti-patterns

- Asking permission for a request you are already authorized to make.
- Writing a per-engagement request wrapper instead of using `./bbq.sh`.
- Treating a login as a stopping point when a recipe would replay it.
- Trying to get past a bot check instead of clearing it once by hand.
- `curl` straight at the target when `./bbq.sh` is what carries the header, the
  jar, the rate limit and the trace.
- Reporting a blind class with no callback, or a reflected string as XSS without
  a dialog from a real DOM.
- Escalating a Tier 3 decision to yourself. Still the worst one.
- Grinding on a WAF for an hour because the payload "should" work.
