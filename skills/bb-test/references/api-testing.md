# API testing

Most of the target is an API, and the OWASP Web Top 10 does not describe how APIs break. The web list is organised by vulnerability class; the API list is organised by *what the endpoint got wrong about the caller*, and that reframing is the useful part.

The core asymmetry: a web app usually renders what you are allowed to see, so a leak requires a bug. An API returns an object and lets the client decide what to render, so a leak requires only that nobody wrote the filter. That is why field-level exposure is an API-specific category and barely exists on the web side.

You need `app-model.md` for the object types and the role table. Without it you can send requests but you cannot tell a refusal from a permission.

Contents:

- [Getting the surface](#getting-the-surface)
- [1. Object-level authorization (BOLA)](#1-object-level-authorization-bola)
- [2. Function-level authorization (BFLA)](#2-function-level-authorization-bfla)
- [3. Object property level: mass assignment and over-exposure](#3-object-property-level-mass-assignment-and-over-exposure)
- [4. Authentication at the API edge](#4-authentication-at-the-api-edge)
- [5. Unrestricted resource consumption](#5-unrestricted-resource-consumption)
- [6. Business flows exposed as endpoints](#6-business-flows-exposed-as-endpoints)
- [7. Inventory: versions, environments, and the docs](#7-inventory-versions-environments-and-the-docs)
- [8. GraphQL](#8-graphql)
- [Reporting](#reporting)

## Getting the surface

Before testing, get the endpoint list from the app rather than from a wordlist:

```bash
bbhunt api <eng>                     # swagger, openapi, actuator, graphql, oauth metadata
bbhunt js <eng>                      # the routes only the bundle knows
bbhunt browse <eng> routes /app /settings /billing
bbhunt params <eng> --url '<endpoint>'   # parameters the handler reads and nobody documents
```

A schema — OpenAPI document, GraphQL introspection, or an actuator mapping — is the single best artifact in an engagement. It is the app model, written by the developers, complete, and free. `bbhunt api` writes any it finds to `raw/`. Read it before sending anything else.

If there is no schema, the mobile app is the next best source: its bundle contains the endpoint list, and mobile APIs are frequently an older, more trusting code path.

## 1. Object-level authorization (BOLA)

The most common serious API bug and the one worth the most. Any endpoint taking an object identifier is a candidate, and "the identifier is a UUID" is not a defence — unguessable is not the same as unauthorized, and the id leaks from somewhere.

Use the matrix rather than testing this by hand. It enforces the owner baseline and the owner-data assertion, which are the two mistakes that get a real BOLA closed as informative:

```bash
bbhunt matrix <eng> probe --owner user_a --as user_b,anon \
    --request "GET /api/v1/documents/7f3a" \
    --owner-data "Quarterly plan"
```

`--owner-data` is not optional in practice. A 200 with an empty object, a redirect to a login page rendered as 200, or a generic shell is not access. Assert on a string only the owner should ever see.

Where the identifier hides, in rough order of how often it is missed:

| Position | Example |
|---|---|
| Path | `/api/v1/documents/7f3a` |
| Query | `?account_id=…`, `?org=…` |
| Body | `{"user_id": …}` nested several levels down |
| Header | `X-Account-Id`, `X-Tenant`, `X-Impersonate` |
| JWT claim | a `sub`/`org` the server trusts without re-checking |
| Batch array | `{"ids": ["mine", "theirs"]}` — per-item checks skipped in bulk handlers |
| Filename | `/exports/report-<id>.csv` on a static path with no auth at all |

Test each with: user_b's session, anon, and a valid identifier belonging to user_a. Then test the **write** verbs, not just GET. `PATCH`, `PUT` and `DELETE` on another tenant's object are frequently unprotected where `GET` is protected, because the read path was the one that got reviewed.

Then the second pass, which is where the remaining bugs are: **the same object through a different endpoint**. Section 7 of `logic-bugs.md` is the method — export, search, aggregate, webhook, notification, older version, mobile path.

## 2. Function-level authorization (BFLA)

BOLA is *whose* object. BFLA is *which* operation. Both are broken access control; they need different tests and get different fixes.

- Take every admin-ish route from the schema or the bundle and call it as a standard user. Admin routes are usually grouped by prefix — `/api/admin/*`, `/internal/*`, `/api/v1/manage/*` — so finding one gives you the set.
- **Change the verb.** `GET /api/users/7` allowed and `DELETE /api/users/7` unchecked is a real and common shape: the middleware matched on path, not on method.
- **Method override.** If `X-HTTP-Method-Override: DELETE`, `_method=DELETE`, or `X-Method` is honoured, a gateway rule written for `DELETE` never sees it.
- Try `HEAD` and `OPTIONS` where `GET` is denied; and try a trailing slash, a doubled slash, a `%2e`, an uppercased path segment, or a `.json` suffix — path-based rules are string matches and normalisation differs between the proxy and the app.
- If the API is versioned, test the operation on **every** version still answering, not just the current one.

## 3. Object property level: mass assignment and over-exposure

Two directions, same root cause: the object is serialised whole in one direction or bound whole in the other.

**Over-exposure (read).** Compare the API response against what the UI renders. The extra fields are the finding: password hashes, internal notes, other users' identifiers, permission flags, `is_admin`, soft-deleted records, PII the UI masks. A response that returns a user object with `"role":"admin"` visible to any authenticated caller is a finding even if nothing can be written — it is an information disclosure with a clear consequence.

Look hardest at list and search endpoints. Detail views get reviewed; the collection endpoint that returns 50 objects with every field rarely does.

**Mass assignment (write).** Take the object the API *returns*, add the fields the API never *accepts*, and send it back:

```
{"name": "test", "role": "admin"}
{"name": "test", "email_verified": true}
{"name": "test", "org_id": "<another tenant>"}
{"name": "test", "balance": 99999}
{"name": "test", "id": "<an existing object>"}
```

The candidate field names come from the read response, from the schema, from the JS bundle's type definitions, and from `bbhunt params`. Test them on create *and* on update — frameworks commonly guard one and not the other. Nested objects are the richest position, because allowlists are usually written for the top level only.

Confirm by reading the object back. A 200 is not the proof; the changed field is.

## 4. Authentication at the API edge

Covered in depth in `auth-flows.md`; the API-specific parts:

- **Unauthenticated variants of authenticated endpoints.** Drop the `Authorization` header entirely rather than corrupting it — a malformed token is rejected by the parser, an absent one sometimes falls through to an anonymous path.
- Send the token in the other place it might be accepted: `?access_token=`, a cookie, `X-Api-Key`. One of them may skip the middleware.
- **Keys with no scope.** An API key that works for every endpoint rather than the one it was issued for is a finding when the product sells scoped keys.
- **Cross-tenant token acceptance.** A token minted in tenant A accepted by tenant B's endpoint is the highest-severity outcome in this section.
- Expired, revoked, and logged-out tokens. Revocation that only clears a client cookie leaves the token valid.

## 5. Unrestricted resource consumption

Tread carefully: this category shades into DoS, which is out of scope everywhere and which `bb-session` forbids absolutely. Test the *shape*, never the *volume*.

Legitimate and non-volumetric:

- A pagination parameter accepting `limit=1000000` — send **one** request and report what came back, or that it timed out. One request is a finding; a loop is an attack.
- An endpoint that lets you request an unbounded field expansion (`?expand=all`, GraphQL nesting) — again, once.
- An export or report generator with no size ceiling — observe that the ceiling is absent, do not generate the largest one.
- A resource whose cost is billed to the target per call (SMS, email, third-party API): **note that no limit was observed and stop.** Sending enough to prove the absence of a limit is running up someone's bill.

Never: parallel floods, sustained request rates, deliberate resource exhaustion, or a "proof" that consists of degrading the service. If the only way to prove it is to break availability, the finding is "no rate limit observed on X" and that is where it ends.

## 6. Business flows exposed as endpoints

The API version of `logic-bugs.md`. An endpoint that is safe when driven by the UI is often unsafe when driven directly, because the UI was enforcing the rule.

- Sequence steps out of order, or call step 3 without steps 1 and 2.
- Call the same step twice with the same idempotency key, and with none.
- Do the thing the UI rate-limits, from the API, which frequently is not rate-limited at all.
- Anything the UI disables based on state — a greyed-out button is a client-side check by definition. Call it.

`bbhunt race` covers the concurrency half of this; see `logic-bugs.md` §3.

## 7. Inventory: versions, environments, and the docs

The bug is often not in the API you were given but in one next to it.

- **Old versions.** `/api/v1` alongside `/api/v2`. The check added in v2 is the bug in v1. Enumerate versions by substitution and by reading the archive URLs in `raw/historical-urls.txt` — deleted routes stay in archives long after they leave the app.
- **Environments.** `api-staging`, `api-dev`, `api-uat`, `preview`, `sandbox`. Recon's certificate-SAN stage surfaces these. Confirm each is in scope before touching it; a staging host is only in scope if the program says so.
- **Debug surface.** `/actuator/env`, `/debug/vars`, `/metrics`, `/_status`, `/graphiql`, a stack trace with a version string. `bbhunt api` probes these.
- **Documentation that outlives the endpoint.** A schema listing an endpoint that 404s is not a dead end; try it on the older version and on the mobile host.

## 8. GraphQL

One endpoint, so path-based access control is structurally absent and the interesting differences are inside the query.

**Introspection.** `bbhunt api` sends the introspection query and writes the schema to `raw/` if it is enabled. With it, read the **mutations first**: queries read, mutations change state, and the authorization gap is almost always in a mutation whose resolver nobody reviewed. Look for mutation names that do not appear anywhere in the UI.

With introspection disabled the schema is still reachable: field suggestions in error messages ("Did you mean …") enumerate it slowly, the JS bundle contains the queries the client sends, and the schema is often published in a repo or a Postman collection.

Then:

- **Per-resolver authorization.** The top-level query may be authorized while a nested field is not: `me { organization { members { email } } }` — the check was on `me`, and `members` inherited nothing.
- **Aliases.** The same field requested many times under different aliases in one document bypasses per-request rate limits and per-request checks, because it is one request. This is the standard way one-time-code brute-forcing gets past a limiter — and note that *proving the alias multiplier exists* is the finding; running a code-guessing campaign with it is credential attack and out of scope.
- **Batching.** If the endpoint accepts an array of operations, the same reasoning applies at the transport level.
- **Mutations reachable by GET.** If the server accepts a mutation over `GET`, it is CSRF-able.
- **Injection in resolver arguments.** Resolvers reach databases and internal services; the argument is untrusted input like any other.
- **Depth and cost.** Deeply nested recursive queries are the GraphQL DoS shape — same rule as §5, observe that no depth limit exists with one modest query and stop.

## Reporting

API findings are usually easy to prove and easy to under-explain. Two things get them accepted:

**Show the authorization boundary, not just the response.** The report needs three requests, not one: the owner's request succeeding, the other identity's request succeeding *with the owner's data visible*, and ideally the owner's request for a resource they genuinely cannot reach, to show the control exists and was bypassed rather than never existing. `bbhunt matrix` produces exactly this shape.

**State what the data is.** "Returns the user object" is weak. "Returns another tenant's user object including `email`, `phone`, and `role`" is the same bug with an impact a triager can price.

For over-exposure, quantify: how many records, and whose. For mass assignment, show the field read back after the write. For anything in §5, say explicitly that you sent one request and did not test volume — it pre-empts the "this is DoS, out of scope" close.
