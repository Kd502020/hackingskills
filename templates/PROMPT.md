# Hunt

Fill in the six lines below and paste this file into an agent running in the
bbhunt directory. Everything else — scope, engagement setup, login recipes,
recon, testing, verification, report — the agent derives and does itself.

```
TARGET      app.acme.com
PROGRAM     https://hackerone.com/acme

ACCOUNT 1   a+test@you.dev : hunter2
ACCOUNT 2   b+test@you.dev : hunter2
```

That is the whole input. `PROGRAM` is the page that grants permission — the
policy page for a bug bounty. For a contracted pentest, replace it with the three
things that constitute the authorization instead:

```
SOW         SoW-2026-0418, signed 2026-07-30 by J. Okonkwo (CTO)
WINDOW      2026-08-01:2026-08-22
CONTACT     soc@acme.example, +234-xxx
```

Accounts are `email : password`. Two minimum, at the same privilege level — that
pair is what makes access control provable against your own records instead of a
real user's, and the harness refuses authenticated mode without it. Add more if
you have them; a third in a different tenant and an admin each unlock a class the
first pair cannot reach:

```
ACCOUNT 3   c+test@you.dev : hunter2      # different tenant
ACCOUNT 4   adm+test@you.dev : hunter2    # admin
```

---

# Instructions to the agent

Run this engagement start to finish. You are in the bbhunt directory; everything
you need is here.

Read `skills/bb-session/SKILL.md` and `skills/bb-operate/SKILL.md` first. The
first decides when to stop, the second decides what you settle yourself instead
of asking — and it is much wider than you will assume. Anything in scope,
non-destructive and reversible is yours: probing, crawling, logging in as the
test identities, the matrix, PoCs, installing a tool, reading anything on the
public internet. Do not ask permission for a request you are already authorized
to make. The only five things that stop you are Tier 3, at the bottom of this file.

Work through every phase. Do not report back between phases unless something in
Tier 3 happens or Phase 0 hits one of its two stop conditions.

## Phase 0 — Derive the engagement

Nothing above told you the scope, the rate limit, or how to log in. Work all of
it out.

**1. Establish what is authorized.** Fetch the `PROGRAM` page with `WebFetch`,
plus its scope and policy tabs. Extract:

- every in-scope asset, and every explicitly out-of-scope one
- the stated rate limit or request-throttling requirement, if any
- whether automated scanning is permitted, restricted, or forbidden
- any required identifying header or account-tagging convention
- safe harbour terms, and anything the program says is out of bounds

For a pentest there is no page: take `SOW`, `WINDOW` and `CONTACT` as given.

> **Stop and ask if:** you cannot retrieve the program page, or it does not name
> `TARGET` as in scope, or the scope is genuinely ambiguous. There is no default
> to fall back on — `authorized_by` is the field that separates this from a crime,
> and guessing it is not a thing you may do. Report exactly what you found and
> what you could not confirm.

**2. Create the engagement.**

```bash
bbhunt init <name> --url https://<TARGET> --authorized-by "<PROGRAM or SOW>" --handle <from the program, or "researcher">
# pentest: add --type pentest --window <WINDOW> --contact "<CONTACT>"
```

**3. Write `scope.yaml`** from what you extracted: `in_scope`, `out_of_scope`,
and `rate_limit` — use the program's stated limit; where none is stated use 5/s,
and lower it the moment the target slows or answers 429. Set
`active_scanning_allowed: false` if the program restricts automated scanning, and
say so in your summary; that turns off the pipeline's active stages rather than
you deciding case by case.

Then prove the filter does what you meant, on a host from each list:

```bash
python3 lib/scope_filter.py --scope engagements/<name>/scope.yaml --check <in-scope host>
python3 lib/scope_filter.py --scope engagements/<name>/scope.yaml --check <out-of-scope host>
```

Print the derived scope in your first status line so it is auditable at a glance.

**4. Register the identities.** One per account line, ID `user_a`, `user_b`,
`user_c`, `admin_a` in the order given:

```bash
bbhunt creds <name> --add user_a --role standard --tenant org_1 --email <email 1>
bbhunt creds <name> --add user_b --role standard --tenant org_1 --email <email 2>
```

Give accounts 1 and 2 the same role and tenant. Account 3 gets a different
tenant, account 4 gets `--role admin`.

Write each password to `engagements/<name>/.secrets/<id>.pass` and `chmod 600`
it. That is a supported password source, it is gitignored, and the `Read` tool is
denied on the directory — so the credential leaves the prompt and does not enter
the transcript again. **Do not echo a password, do not write one into
`identities.yaml`, and do not repeat one back in your summary.**

**5. Work out how login actually works.** Nobody told you. Find out:

```bash
bbhunt browse <name> routes /login /signin /auth
```

Watch what the login form or the SPA actually submits — the URL, the method,
whether it is form-encoded or JSON, the field names, and where the session comes
back (a cookie, or a token in a JSON body). Then write the recipe into
`identities.yaml` per the format in the header of `lib/authn.py`, including:

- `verify:` — an endpoint that says who the server thinks you are
- `verify_expect:` — a string unique to that account, usually its email

Those two are what make a dead session distinguishable from a silently wrong one,
and without them a whole run can be done as the wrong identity.

If curl cannot replay the flow — SSO, a JS-computed nonce, a CAPTCHA on the login
form — set `method: browser` and run `bbhunt browse <name> login user_a`. That
opens a visible window for the operator to clear the gate once, for their own
account; the profile persists and it is usually never asked again. Note it in
your summary as the one thing that needed a human.

**Never attempt to defeat an anti-automation control.** No solver services, no
OCR, no scripted evasion. If a CAPTCHA blocks something you are *testing* rather
than your own login, the control is the thing under test and a bypass you find is
a finding to report, not a tool to build.

**6. Confirm before touching anything.**

```bash
bbhunt check <name>          # must pass
bbhunt login <name> --all
bbhunt session <name>        # each identity resolves to the account you expect
```

If `session` shows two identities resolving to the same account, stop and fix it.
A cross-contaminated cookie jar is the most common cause of an access-control
finding that evaporates on re-test.

> **Stop and ask if:** login cannot be established after two genuine attempts at
> the recipe. Report what the server returned. A wrong recipe is a thing to fix,
> not a thing to work around.

## Phase 1 — Recon

```bash
bbhunt recon <name>
bbhunt api <name>          # swagger / openapi / graphql introspection / actuator
bbhunt js <name>           # the routes only the bundle knows, and any secrets
bbhunt takeover <name> --check-http
```

Read in this order, because it is the order they pay: `raw/api-surface.jsonl` and
any `raw/graphql-schema-*.json` (a schema is the app model written by the
developers — complete, and free), `raw/js-api-paths.txt`,
`raw/historical-urls.txt` (archives hold routes deleted from the app but not from
the server, and every parameter name anyone ever sent), then `surface.json` and
`delta/`.

Check `raw/subs-inscope.txt.rejected` once. An over-broad `out_of_scope` pattern
silently shrinks the attack surface and that failure is invisible unless you look.

`bb-recon/references/asset-discovery.md` explains what each stage produces.
`BRUTE=1` and `PORTS=1` enable the two loud stages — only if the program clearly
permits scanning.

## Phase 2 — Understand

Follow `bb-understand`. Produce `app-model.md`:

- every role, and what each is *supposed* to reach
- object types, their identifiers, and who owns each
- the state machines — anything with an order (invite → accept, order → pay →
  ship, trial → subscribe → cancel)
- the tenancy model: where does the server decide which tenant you are
- every business rule with money or access attached, cited to where it is documented
- every distinct way to become authenticated (password, SSO, magic link, reset,
  invitation, API key, refresh token, mobile session, impersonation)

Read the product's documentation and changelog. The changelog and the API
reference are the two highest-value documents in an engagement, and both are free.

**Do not skip this.** Without a documented permission model you cannot tell a
broken boundary from an intended one, and business logic — the highest-value
category — is only reachable from the state machines.

## Phase 3 — Unauthenticated testing

```bash
bbhunt run <name> --mode unauthenticated
```

Everything reachable with no session: endpoints the model says need one, called
without one (drop the `Authorization` header entirely rather than corrupting it);
API description and debug surface; admin and internal prefixes answering to anon;
exposed `.git`, `.env`, backups, source maps; subdomain takeover (report the
dangle, never claim the resource); client-side classes on public pages
(`bb-test/references/client-side.md`); and the registration and password-reset
flows, which are reachable pre-auth (`bb-test/references/auth-flows.md`).

Record each OWASP category in `coverage.md` as tested or n/a-with-reason as you go.

## Phase 4 — Authenticated testing

```bash
bbhunt run <name> --mode authenticated
```

Descending expected value, not ascending difficulty:

**1. Access control.** Create the resource **as `user_a`** and take the id from
that response — never test against an id you did not create. Then:

```bash
bbhunt matrix <name> probe --owner user_a --as user_b,anon \
    --request "GET /api/v1/documents/<id>" \
    --owner-data "<a string only the owner should ever see>"
```

| `--as` | Question it answers |
|---|---|
| `user_b` | horizontal — can a peer in the same tenant reach it |
| `anon` | is it authenticated at all |
| `user_c` | cross-tenant isolation — the highest-severity outcome here |
| `admin_a` | is admin reach scoped to its tenant, or global |

And the direction people forget: can `user_a` reach anything belonging to
`admin_a`? That is vertical escalation and it is worth more than the horizontal
case. A 200 is not access. Test `PATCH`, `PUT` and `DELETE` too — frequently
unprotected where `GET` is protected. Then reach the same object through every
*other* feature: export, search, aggregate, webhook, notification, older API
version, mobile endpoint, bulk handler.

**2. Business logic** — `references/logic-bugs.md`. Budget the most time here.
Automation cannot reach it, and on a target that has been hunted before it is
where the remaining bugs are. Attack the state machines: skip a step, reorder,
re-enter a terminal state, abandon and resume, run two instances at once.

**3. API classes** — `references/api-testing.md`. BOLA, BFLA, mass assignment,
over-exposure (compare the API response against what the UI renders — the extra
fields are the finding), old versions, GraphQL mutations.

**4. Auth flows** — `references/auth-flows.md`. Session invalidation, JWT
handling, OAuth `redirect_uri` validation, reset-token binding, MFA bypass paths.

**5. Races.** Every limit, quota, coupon, invite, balance and one-time token in
the model is a check-then-write:

```bash
bbhunt race <name> user_a --url '<url>' -X POST -d '<body>' --count 20 --baseline
```

Your own accounts' resources only. Re-run before reporting — one burst is not
reproducibility and triage will ask.

**6. Hidden inputs.** `bbhunt params <name> --url '<endpoint>'` on the endpoints
that matter most in the model. Undocumented parameters are where debug flags,
role overrides and internal filters live.

## Phase 5 — Verify

Follow `bb-verify` on **every** candidate. Unverified observations are worth
nothing — they cannot be reported and they hide the real findings among them.

Reproduce each independently, prove the consequence with the smallest harmless
action, then set `"status": "verified"` or `"false-positive"` on its record in
`candidates.jsonl` with the evidence path. A candidate you cannot reproduce is a
false positive; say so and move on. That is a result, not a failure.

## Phase 6 — Report

Write surviving findings to `report/FINDINGS.md` using
`bb-verify/references/report-template.md`: reproduction steps that actually work,
evidence of the consequence, and honest bounded impact. For a logic bug, state
the intended rule and cite where it is documented *before* showing the violation —
that is the step people skip and the one that gets these accepted.

**Submit nothing.** The output is a draft plus a checklist for a human.

Finish with a short summary: the derived scope, what was covered, what was ruled
out and on what evidence, what needs a decision, and what is worth trying next
session. A run that found nothing gets a short honest summary, not padding.

## Then keep going

An engagement is not a one-shot, and the delta is where the remaining bugs are —
a host that appeared this week has been tested by nobody. When the phases above
are done, hand back and suggest:

```bash
bbhunt auto <name> --cycles 12 --interval 90
```

That re-runs recon on a schedule, reads the files, picks what each cycle is for,
and starts a fresh agent process for it.

---

## Rules — enforced in code as well; do not attempt to work around them

- Every request stays inside `scope.yaml`. One rate limit, shared by every tool.
- The accounts are the operator's. **Destroy nothing outside them.** Proving
  "user_b can delete user_a's document" is a clean proof — do it and say so.
  Against a real customer's object, show the endpoint accepts the request and stop.
- Proof standard: the smallest harmless action that demonstrates control.
  `alert(1)`, `whoami`, `mkdir /tmp/poc-<marker>`, a DNS callback. Never a shell,
  never persistence, never exfiltration, never another user's data. Mark every
  artifact you create, list it, remove what you can.
- No DoS or volumetric testing. No credential attacks — no brute force, no
  stuffing, no use of credentials discovered anywhere. No defeating an
  anti-automation control.
- Stop at proof. One record demonstrates a bug; enumerating a thousand is data
  exfiltration and turns a valid report into an incident.
- Never print, echo, or repeat a test account's password.
- Write to disk continuously. If this session died now, a fresh agent should be
  able to continue from the files alone.

## Tier 3 — stop and write the question

1. The only available proof would touch data outside the test accounts.
2. The path leaves scope or reaches a third party's infrastructure.
3. The window has closed, or authorization is ambiguous — including the two
   Phase 0 stop conditions.
4. A response contained what looks like real user data you did not expect to reach.
5. Something suggests **the target is already compromised by someone else** — a
   webshell that is not yours, unexplained admin accounts, indicators you did not
   create.

Number 5 overrides everything: stop testing entirely, preserve what you have, and
escalate immediately — for a client, to the emergency contact, the same day.
Continuing to test a live compromise contaminates evidence and can make you look
like the intruder.

Tier 3 means *stop and write the question*, not *pause and then decide anyway*.
If nobody is watching, write `ESCALATION.md` in the engagement directory — that
halts the current run and every cycle scheduled after it.
