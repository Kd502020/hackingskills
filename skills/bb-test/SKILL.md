---
name: bb-test
description: Run scope-safe manual-depth testing across the full OWASP Top 10:2025, for bug bounty or contracted pentest engagements, in one of two modes — unauthenticated (no credentials needed) or authenticated (requires at least two test accounts so broken access control can actually be proven) — tracking coverage against public checklists like HowToHunt and the OWASP WSTG. Use this skill whenever the user wants to test, probe, or hunt on a mapped application, mentions OWASP, IDOR, BOLA, BFLA, SSRF, injection, business logic, privilege escalation, access control, tenant isolation, or authenticated testing, hands over test credentials, or asks what to test or which checklist to follow. Requires app-model.md from bb-understand. Do not use it for asset discovery — that is bb-recon — or for confirming a candidate finding — that is bb-verify.
---

# Testing

Testing sits between understanding and verification. `bb-recon` produces a surface map, `bb-understand` produces a model of what the application does, this skill works that surface and produces *candidates*, and `bb-verify` decides which candidates are real. Never skip the last step — nothing that comes out of here is a finding yet.

## This is manual hunting, executed by an AI

The mode is a human expert working a target carefully, not a scanner sweeping it. That distinction should change what you actually do:

- **Reason from the model, not from a payload list.** Before sending anything, say what you expect to happen and why, based on a specific fact in `app-model.md`. If you can't state the hypothesis, you're guessing, and guessing at volume is what scanners do.
- **Follow the interesting thread.** An unexpected error, a timing difference, a field the API returns that the UI never shows — those are worth ten minutes of thought each. Automation discards them because they don't match a signature.
- **Depth over breadth.** One well-understood endpoint worked properly beats two hundred endpoints sprayed. The bugs still available on a mature target are the ones that needed someone to think.
- **Chain.** A single low-severity issue is usually a duplicate. The same issue combined with two others is often the report nobody else filed.

Automation has a place inside this — nuclei for known-CVE leads once the stack is known, wordlists for content discovery, a script to replay a matrix across identities. Those are instruments you point at a specific question. They are not the method.

### On "no automated scanning" clauses

Agentic testing and scanning are different activities and the traffic shows it: hundreds of deliberate requests derived from hypotheses, not hundreds of thousands derived from a template list. Nothing fires without a reason, nothing destructive fires at all, and the rate limit is the engagement's.

But some rules of engagement predate agents and say "no automated tools" without defining the term. Where that language exists and is ambiguous, ask the program before running, and record the answer in `scope.yaml`:

```yaml
rules_of_engagement:
  active_scanning_allowed: true
  agent_testing_confirmed: "asked 2026-08-01, program confirmed in ticket #4471"
```

One message costs nothing and gives you something to point at if it's ever questioned. If the program says no, that's the answer — human-driven testing only on that target, or move on. Getting this in writing beforehand is the same move as clarifying whether an asset is in scope, and it protects a reputation that takes years to build.

When you do use nuclei or wordlists inside a session, that's a scanner running under the clause regardless of who directed it — so it's covered by the same permission and the same rate limit.

## Proof standard — read this before sending anything

**Read `references/proof-standards.md` before your first session and follow it without exception.**

Two rules govern everything here: every PoC does the smallest harmless thing that demonstrates control (`alert(1)`, `whoami`, `mkdir /tmp/poc-<marker>`, a DNS callback), and you never delete or modify data you don't own. Data belonging to your own test accounts, or accounts the client provisioned, is yours to destroy if a test needs it. Everything else is read-only, and you stop at proof.

That file has the per-class table, the marker-and-cleanup convention, the absolute stops (no DoS, no lateral movement, no credential use, no persistence), and what to do if a test goes further than intended.

## Long or unattended runs

For anything beyond a short focused session, read `bb-session` first. It covers the run discipline this skill assumes: retiring a hypothesis's context when it resolves rather than accumulating one long thread, turn and spend budgets, a reflection checkpoint at 60% of budget, forcing a strategy change after three near-identical attempts, and the escalation tiers that decide when to proceed versus stop and ask.

That last part matters here specifically. When the only available proof would touch data outside your test accounts, or a response comes back holding real user data you didn't expect to reach, that is a stop-and-ask, not a judgment call to make mid-run.

## Prerequisite: the application model

Check for `app-model.md` before planning anything. If it doesn't exist, go to `bb-understand` first.

This isn't process for its own sake. Three things in this skill are impossible without it:

- **The access control matrix needs the object table and the roles table.** Without a documented permission model you cannot tell a broken boundary from an intended one, and you will report features as bugs.
- **Coverage planning needs the stack.** Half the OWASP categories are ruled in or out by facts in the model — no template engine means no SSTI, no upload means no upload chain, GraphQL means a whole surface REST doesn't have. Testing everything against everything is how people generate noise.
- **The highest-value category, insecure design, is only reachable from the state machines.** Those bugs are well-formed requests in an illegitimate order. You cannot find them without knowing the legitimate order.

If the user wants to skip ahead, say what it costs: without the model you are limited to the classes a scanner also finds, which are the classes everyone else has already reported.

## Coverage planning

Read `references/owasp-coverage.md` before your first session on a target. It maps all ten OWASP Top 10:2025 categories to what's actually testable in a bug bounty context and to the public checklists that cover each — HowToHunt, OWASP WSTG, the API Security Top 10, PortSwigger Academy.

Use it as a **coverage instrument, not a payload list**. Its job is telling you what you haven't looked at. Decide from `app-model.md` which categories are plausible here, walk those, and record the rest as not-applicable with a reason. A category marked `n/a — no server-side rendering` is a complete coverage entry; an empty one is a gap.

Maintain `coverage.md` per target using the table in that reference. It's what tells you, three sessions in, whether you've actually covered the surface or just kept re-testing the parts you enjoy.

## Mode selection

Ask if it isn't obvious from context. Most sessions end up doing both, in this order.

| | Unauthenticated | Authenticated |
|---|---|---|
| Credentials | None needed | **At least two accounts, required** |
| Reaches | Public surface, pre-auth logic | Everything behind login |
| Main classes | Exposure, misconfiguration, pre-auth logic flaws | Broken access control, tenant isolation, privilege escalation |
| Blocked without prereqs | No | Yes — do not start |

Run unauthenticated first even when you have credentials. It's cheaper, it's lower risk, and anything you find pre-auth is worth more at the same severity because the attacker persona is "anyone on the internet."

---

## Unauthenticated mode

No credentials, so no setup beyond scope. Everything you touch here is reachable by any anonymous user, which means the realistic-attacker question in `bb-verify` will land favourably — but it also means everyone else hunting this program has already looked. Prioritize the surface that recon flagged as *new*.

What's in reach without a session, by OWASP category:

- **A02 misconfiguration** — files, backups, configs, source maps, `.git`, debug endpoints, exposed admin interfaces, verbose errors, CORS, TLS, subdomain takeover from dangling CNAMEs. Check the program page first: missing headers and clickjacking are accepted risk on many programs.
- **A03 supply chain** — client-side dependencies with known CVEs, broken link hijacking, unclaimed package names referenced by the bundle. See `references/dependency-confusion.md` for the ethically bounded PoC method if a candidate surfaces.
- **A04 cryptographic** — token entropy on reset and invite flows, secrets in URLs, TLS configuration.
- **A05 injection** — reflected XSS and any injection reachable pre-auth, scoped to what the stack makes plausible. See `references/injection.md` for SQLi/NoSQLi/command/SSTI/XXE/SSRF detail.
- **A07 authentication** — registration, password reset, invitation and email-verification flows, OAuth callbacks, username enumeration, anything that issues a token before you have one.
- **A01 auth bypass** — endpoints that should require a session and don't. The highest-value class here and the natural bridge into authenticated mode: build the endpoint inventory while logged in, then re-request every one of them with no session at all.

Rate limits and the identifying header from `scope.yaml` apply exactly as they do in recon.

---

## Authenticated mode

### Hard prerequisite: two accounts minimum

Do not begin authenticated testing with a single account. This is not a style preference — with one account, broken access control is unprovable and untestable in an acceptable way.

Two reasons, and the second is the one that matters:

**You cannot demonstrate it.** Access control is a claim about *whose* data. With one identity you can only observe that a request succeeds, which tells you nothing — of course your own record loads. Proof requires: resource belongs to A, request made as B, request succeeds. That needs B.

**The alternative is testing on real users.** Someone with one account tests IDOR by incrementing an ID until they hit a record that isn't theirs. That record belongs to an actual person. You have now accessed a stranger's data without authorization, which is outside every program's rules of engagement regardless of the wildcard scope, and the report contains PII you shouldn't hold. Two accounts you control eliminates this entirely: you exercise the bug against yourself.

If the user only has one account: stop and get a second. Most programs either provide test accounts on request or allow self-registration. Ask the program if neither works — that request is normal and they answer it routinely.

### Credential setup

Write `identities.yaml`. Keep it out of version control; the file has real secrets in it.

```yaml
target: https://app.example.com
identities:
  - id: user_a
    role: standard
    tenant: org_1
    login: { email: "a+bb@myhandle.dev", password_env: "BB_PASS_A" }
  - id: user_b            # same privilege as A, different owner -> horizontal
    role: standard
    tenant: org_1
    login: { email: "b+bb@myhandle.dev", password_env: "BB_PASS_B" }
  - id: user_c            # different tenant -> isolation (optional but valuable)
    role: standard
    tenant: org_2
    login: { email: "c+bb@myhandle.dev", password_env: "BB_PASS_C" }
  - id: admin_a           # higher privilege -> vertical (optional)
    role: admin
    tenant: org_1
    login: { email: "adm+bb@myhandle.dev", password_env: "BB_PASS_ADM" }
```

Passwords come from environment variables, never inline. `anon` is always available implicitly and always part of the matrix.

The minimum viable set is A and B at the same privilege level in the same tenant — that covers horizontal access control, which is where most of the paid bugs are. Add `user_c` if the app is multi-tenant and `admin_a` if roles exist; each one opens a class of bug the others can't reach.

### Session capture

Write each identity's login flow into `identities.yaml` as a recipe once, then:

```bash
bbhunt login <eng> --all            # establish every session
bbhunt login <eng> --all --ensure   # before a long batch: verify, re-auth only if dead
bbhunt session <eng>                # what state am I resuming from
```

Sessions stay genuinely isolated — one cookie jar and one token file per identity, handled for you. Cross-contaminated sessions produce findings that evaporate on re-test, and they're the single most common cause of an IDOR that "worked yesterday."

Never reuse a stale session mid-run: an expired token returns 401 and looks exactly like access control working correctly, which is how a real finding gets discarded. `./bbq.sh` handles this by itself — on a 401 it replays the recipe and retries once. When the 401 *is* the thing you are testing, pass `--no-renew` so it stays a 401.

Second factors are not a reason to involve a human. These are your own accounts; put the TOTP seed in `.secrets/<identity>.totp` and the code is generated at the instant of the request. For a flow curl cannot replay at all — SSO, a JS-computed nonce, a login form behind a CAPTCHA — use `method: browser`, clear the gate yourself once in the visible window, and the captured session carries the rest of the run. See `bb-operate`.

### The access control matrix

For each interesting endpoint, build a row. Read `references/bac-matrix.md` for the full construction, the expected-result table, and the class-by-class breakdown — read it before your first authenticated run, it's short.

Run the rows mechanically rather than by hand:

```bash
bbhunt matrix <eng> probe --owner user_a --as user_b,anon,user_c \
  --request "GET /api/v1/documents/7f3a" --owner-data "Quarterly plan"
```

It establishes the owner's baseline first and refuses to continue without one, classifies each cell by the relationship between the identities, asserts on the owner's data rather than the status code, and appends anomalies to `candidates.jsonl` with `verified: false`. If the strings you named aren't in the owner's own response, it tells you the assertion could never have fired instead of reporting a clean matrix. Use `--spec matrix.yaml` for a whole resource table; format in `bb-operate/references/tooling.md`.

That does not replace reading the rows — it removes the two mistakes that are pure mechanics. The judgment is still yours: which endpoints have owners, what data proves ownership, and whether a cell that came back 200 is a breach or a documented feature.

The core shape it implements: take a resource that belongs to A, then request it as every other identity.

```
Resource: /api/v1/documents/{doc_owned_by_A}

  as user_a    -> expect 200   (baseline — establish this FIRST)
  as user_b    -> expect 403/404, a 200 is horizontal BAC
  as anon      -> expect 401,     a 200 is an auth bypass
  as user_c    -> expect 403/404, a 200 is a tenant isolation failure
  as admin_a   -> may be 200 legitimately; check the app's own rules
```

**Establish the A baseline first, every time.** If A can't reach it either, a 404 for B proves nothing — the endpoint may simply not exist, and "404 for the wrong user" is the most common false-positive IDOR there is. No baseline, no test.

**A 200 is not access.** Check the body. A 200 with an empty result set, a filtered response, or a generic error page is access control working. The test asserts on the presence of A's actual data in B's response, and you should know what that data is before you look for it.

Beyond the object-level matrix, the classes worth walking: function-level access (can B call admin-only endpoints directly, not just see the button), mass assignment (can B set `role` or `tenant_id` in a request body), state transitions (can B advance A's workflow), and token handling (does A's token still work after A logs out or changes password). `references/bac-matrix.md` covers each.

### Beyond access control

A01 is the biggest category by volume behind login, but A06 business logic is where the value is on a picked-over target — access control bugs get found by everyone running a matrix, logic bugs need someone who understood the product. Once the matrix is walked, weight your remaining time accordingly:

- **A06 insecure design — the business logic work. Budget the most time here.** Read `references/logic-bugs.md`. This is the category automation cannot reach, because every request involved is well-formed, authenticated, and individually legitimate; the bug is the order, the value, the timing, or the combination. It is also, on any target that has been hunted before, where the remaining bugs are. Three questions drive it: what does the app assume I can't do, what's every path that isn't the intended one, and how many different features reach the same data.
- **A05 injection** — authenticated input reaching an interpreter, scoped to the stack. Stored XSS in profile and content fields, SSTI where a template engine renders user input, injection in search, filter, and export parameters. Full detail in `references/injection.md`; if the stack fingerprints to a known framework and version, check `references/framework-quickwins.md` first — several frameworks have a known 1-request RCE chain worth ruling in or out before a slower manual sweep.
- **A07 authentication** — session invalidation, MFA enrolment, email change, account linking, the full takeover chains. `references/auth-flows.md` is the structural coverage — including §9, adding a new login method to an account that already has one, the credential-binding pattern that turns a stolen token into permanent account takeover; `references/otp-mfa-bypass.md` is the mechanical checklist once you're testing an OTP/2FA verification endpoint specifically.
- **A08 integrity** — deserialization and file upload where the model says the surface exists. Opaque tokens and cookies worth fingerprinting against `references/deserialization.md`'s wire-signature table before assuming they're just session IDs.
- **A10 exceptional conditions** — do error paths enforce weaker authorization than the happy path? A malformed request that skips a check is a real finding. Resource exhaustion is not; it's out of scope.
- **AI/LLM feature surface** — if the app embeds a chatbot, an AI search feature, or an MCP integration, that's still in scope under the usual access-control and injection lens, not a separate discipline. See `references/llm-ai-attacks.md`.

### Blind classes need a channel; execution needs a DOM

Two candidate types are worthless without a mechanical signal, and both have one available.

**Anything blind — server-side fetch, XML parsing, blind injection — needs a callback.** Bring the channel up once at the start of the session and use one tag per candidate, so a hit names the hypothesis that caused it:

```bash
bbhunt oob <eng> start
HOST=$(bbhunt oob <eng> payload --tag c-14 --quiet)
./bbq.sh user_a "https://app.example.com/api/import?url=http://$HOST/"
bbhunt oob <eng> check --tag c-14 --wait 30
```

No callback is not proof of absence — egress is often filtered — so try the DNS-only form of the payload, then a timing or error differential, and if none of it lands, record the candidate as unconfirmed. Do not carry it forward: "theoretical SSRF, no confirmation" is precisely what `bb-verify` discards, and discarding it yourself is cheaper.

**A payload appearing in a response body is reflection, not XSS.** Encoding context, CSP, and sanitisation all sit between the two. Confirm execution in a real DOM:

```bash
bbhunt browse <eng> dialog 'https://app.example.com/search?q=<img src=x onerror=alert(1)>'
```

`alert(1)` and nothing more — the proof standard applies here exactly as it does everywhere else.

### The deep references

`references/owasp-coverage.md` has the full breakdown per category, including which are genuinely not testable from black box, and pointers into HowToHunt, WSTG, SecLists, PayloadsAllTheThings, and nuclei templates for each. The rest are per-area and worth opening when you reach that area rather than up front:

| Read | When |
|---|---|
| `references/logic-bugs.md` | A06 and the business-logic budget. State machine violations, quantity/price/currency, races, quota abuse, identity relationships, time logic, cross-feature interaction, failure paths. The deepest file here and the one with the best yield. |
| `references/api-testing.md` | The target is mostly an API — BOLA, BFLA, mass assignment, over-exposure, versioning and environments, GraphQL. Start here after `bbhunt api` finds a schema. |
| `references/auth-flows.md` | Registration, reset, sessions, JWT, OAuth/OIDC, SAML, MFA. Every distinct way to become authenticated is a separate door; this enumerates them. Also covers credential-binding/account-linking abuse (§9) — adding a new login method to an account that already has one, and the chain that turns a stolen token into permanent ATO. |
| `references/otp-mfa-bypass.md` | The target has an OTP/2FA verification step specifically. Mechanical checklist: response/status tampering, type confusion, identifier mismatch, cross-account and cross-flow code reuse, race conditions, header-based side doors. Companion to `auth-flows.md` §7, read that first for the structural bypasses. |
| `references/client-side.md` | XSS in all four flavours, postMessage, prototype pollution, CSPT, CSRF, CORS, cache poisoning and deception, and when clickjacking counts. Proof standard here is execution, never reflection. |
| `references/injection.md` | SQLi, NoSQLi, command injection, SSTI, XXE, SSRF — differential and blind detection methods, minimum-proof per class. |
| `references/deserialization.md` | Opaque tokens and cookies worth fingerprinting as serialized objects. Wire-signature table per language, gadget-chain tooling, the ASP.NET ViewState/padding-oracle chain. |
| `references/llm-ai-attacks.md` | The target embeds a chatbot, AI search, or an MCP integration. Tool-description poisoning, RAG/indirect injection, system-prompt extraction, key harvesting. |
| `references/framework-quickwins.md` | The stack fingerprints to a specific framework and version. Per-framework 1-request RCE chains, version-gated. |
| `references/dependency-confusion.md` | An internal package name leaked and doesn't exist on the public registry yet. The only acceptable PoC method — callback-only, immediate unpublish after confirmation. |
| `references/bac-matrix.md` | Before your first authenticated run. Short. |
| `references/proof-standards.md` | Before your first session, without exception. |

### Safety while testing

- **Only your own accounts.** Every identity in the matrix is one you control or the client provisioned. No exceptions, no "just to confirm the ID range."
- **Destroy only what you own.** Both A and B are your accounts, so deleting A's document as B is a clean, complete proof — do it, and say so. Against a real customer's object you do not delete: show the endpoint accepts your request via a read, an error difference, or a `HEAD`/`OPTIONS` probe, and state in the report that you stopped deliberately.
- **Stop at proof.** One record demonstrates the bug. Enumerating a thousand is data exfiltration and converts a valid report into an incident.
- **Mark your artifacts.** Anything you create carries `poc-<handle>-<date>`. List them in the output and remove what you can.
- **Everything through the scope filter**, same as recon. An authenticated session doesn't widen your scope.

Full per-class detail in `references/proof-standards.md`.

---

## Output

Testing produces `candidates.jsonl`, not findings. One record per observation:

```json
{"id": "c-014", "class": "bac-horizontal", "endpoint": "GET /api/v1/documents/{id}",
 "baseline": {"identity": "user_a", "status": 200},
 "observed": {"identity": "user_b", "status": 200, "contains_owner_data": true},
 "evidence": "evidence/c-014/", "verified": false}
```

`verified` stays false. Every candidate goes to `bb-verify`, which will independently rebuild the PoC in a clean environment and try to disprove it. Do not write a report from this skill, and do not tell the user something is confirmed — you observed a response, which is not the same thing.

Hand back a short summary: what was tested, what the matrix covered, which cells came back anomalous, and which candidates are worth taking to verification first.

## Anti-patterns

- Starting authenticated testing with one account.
- Testing access control against IDs you didn't create.
- Treating a 200 as access without checking the body for the other user's data.
- Skipping the A baseline, then reporting B's 404 as a fix.
- Running the whole matrix against every endpoint. Pick the endpoints that touch owned resources — that's where BAC lives. A stateless health check has no owner.
- Reusing one cookie jar across identities.
- Firing payloads you haven't read. PayloadsAllTheThings and SecLists contain destructive examples next to benign ones — take the detection payload, never the exploitation one.
- Escalating past proof because the path looked interesting. Reaching an internal service proves SSRF; exploring the internal network is an authorization you don't have.
- Calling anything from this skill confirmed.
