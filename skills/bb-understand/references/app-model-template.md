# app-model.md template

Fill this as you go. Mark anything you couldn't determine as `UNKNOWN` rather than deleting the line — the unknowns are your research queue, and a gap you've written down is a gap you'll come back to.

```markdown
# Application model: [name]

Program: [link]  ·  Target: [host]  ·  Mapped: [date]

## Purpose

[One paragraph in a customer's words. What is this for, who buys it, what job does it do.]

Value in the system: [money / credits / quotas / content / access to other people / reputation]

## Roles

| Role | Documented capabilities | Source | Notes |
|---|---|---|---|
| owner | | pricing page | |
| admin | | docs | |
| member | | docs | |
| viewer | | UNKNOWN | boundary undocumented — likely soft |

Undocumented boundaries: [list them — this is where the bugs are]
Impersonation / support access: [exists? how invoked?]

## Tenancy

Model: [single-user / teams / multi-tenant orgs]
Can a user belong to multiple tenants: [y/n]
Tenant resolved by: [path / subdomain / header / token claim / session] ← if client-supplied, flag it
Cross-tenant features: [sharing, transfer, public links]

## Objects

| Object | Owner | Identifier | Shareable | Endpoints |
|---|---|---|---|---|
| document | user | uuid | via link | GET/PUT/DELETE /api/v1/documents/{id} |
| order | user | sequential int | no | ... |
| api_key | org | prefix+random | no | ... |

[Each row is a row in the bb-test access control matrix.]

## Authentication

Mechanism: [session cookie / JWT / OAuth / SAML / API key / magic link]
Token details: [storage, lifetime, refresh, claims if JWT]
MFA: [available? enforced? recovery flow?]
SSO: [provider, IdP-initiated?]

Flows, end to end:
- Registration: [steps, verification, what's checked]
- Login: [steps, lockout, remember-me]
- Password reset: [token format, lifetime, single-use?, what it binds to]
- Email change: [verification of old address? new?]
- Invitation: [who can send, what it grants, does it expire]
- Logout: [server-side invalidation or client-side only?]

## State machines

### [Flow name, e.g. Order lifecycle]
States: draft → submitted → approved → fulfilled → closed
Also: → cancelled (from any pre-fulfilled state), → refunded (from fulfilled)

Who can trigger each transition: [role per transition]
Terminal states: [which, and can they be re-entered?]
Skippable steps: [UNKNOWN — test]

[Repeat per flow. Checkout, onboarding, KYC, publishing, approval, subscription.]

## Business rules

[Every rule the docs state, with its source. Each is a testable assertion and
the input to logic-bug testing. Undocumented rules you inferred go here too,
marked as inferred — those are weaker reports but often better bugs.]

| Rule | Source | Tested |
|---|---|---|
| A refund can only be issued once per order | help centre /refunds | |
| Only the org owner can transfer billing | docs /billing | |
| Trial accounts limited to 3 projects | pricing page | |
| Invites expire after 7 days | INFERRED from UI copy | |

## Trust boundaries

| Input | Reaches | Class it predicts |
|---|---|---|
| profile bio | rendered in other users' browsers | stored XSS |
| webhook URL field | server-side HTTP request | SSRF (A01 in 2025) |
| report template name | template engine | SSTI |
| CSV import | parser | XXE / injection / path traversal |
| avatar upload | storage + reserve | file upload chain |

## Integrations

Payments: [processor, what's client-controlled]
Storage: [S3/GCS — signed URLs? bucket naming?]
Email: [provider, templating]
OAuth providers: [list]
Webhooks: [outbound? user-configurable destination?]
AI/LLM features: [any user input reaching a model, and what that model can do]

## Tech stack

Framework: [ ]     Language: [ ]     Server: [ ]
API style: [REST / GraphQL / gRPC / tRPC]  ← GraphQL opens a distinct surface
Database: [ ]      Hosting: [ ]      CDN/WAF: [ ]
Client: [SPA framework, source maps available?]
Versions visible: [ ]

## Documentation found

- API reference: [url]
- Changelog: [url]  ← recent entries = fresh surface
- Help centre: [url]
- Developer portal / SDKs: [urls]
- Public repos: [urls]

## Program constraints

Out of scope classes: [from the program page]
Known issues / accepted risks: [from the program page]
Areas the program says it cares about: [ ]

## Unknowns

[Everything marked UNKNOWN above, collected. This is the research queue.]

## Prioritized hypotheses

Given the above, the classes most likely to be productive here:

1. [class] — because [specific fact from the model]
2. ...

[Be specific. "IDOR because sequential order IDs and a documented viewer role
whose read boundary isn't specified" is useful. "IDOR because APIs have IDOR"
is not.]
```

## Notes on filling it

**The roles table is the most important thing in the file.** Everything in access control testing is judged against it. If it's wrong or guessed, every access control finding you produce is suspect.

**Write the unknowns down.** A model with fifteen `UNKNOWN` markers is more useful than one that looks complete because you quietly dropped the parts you couldn't work out.

**Revisit it when a finding turns out to be intended behaviour.** That's a model error, and the fix belongs here, not in the report. Update the roles table or the state machine so the same mistake doesn't recur.

**The changelog is worth a standing check.** Recently shipped features have had the least testing by anyone, including the vendor. A model that's a month stale points you at surface everyone else has already picked over.
