# Access control test matrix

Read before your first authenticated run. Contents:

- [Building the matrix](#building-the-matrix)
- [Expected results](#expected-results)
- [Class 1: object-level (horizontal)](#class-1-object-level-horizontal)
- [Class 2: function-level (vertical)](#class-2-function-level-vertical)
- [Class 3: tenant isolation](#class-3-tenant-isolation)
- [Class 4: mass assignment](#class-4-mass-assignment)
- [Class 5: state transitions](#class-5-state-transitions)
- [Class 6: session and token handling](#class-6-session-and-token-handling)
- [False positives](#false-positives)

## Building the matrix

The unit of testing is (resource, identity), not (endpoint, payload). Access control is a question about ownership, so the matrix only makes sense for endpoints that touch an owned object.

1. **Inventory owned resources.** Log in as `user_a` and create or locate one of each object type the app manages — document, order, message, project, API key, invoice. Record each identifier.
2. **Inventory the endpoints that touch them.** From the recon crawl plus what the app itself calls. Include every method the endpoint accepts, not just the one the UI uses; `GET /api/orders/7` and `DELETE /api/orders/7` are frequently protected by different code.
3. **Establish the A baseline for each.** Confirm the legitimate owner gets a real 200 with real data. Record the response shape and a distinctive string from A's data — that string is what you'll grep for in other identities' responses.
4. **Walk the identities.** For each (resource, endpoint) pair, replay as `user_b`, `anon`, `user_c`, `admin_a`.
5. **Record every cell**, including the ones that behaved correctly. A matrix with only the anomalies in it can't tell you what you skipped.

Don't run the full matrix against every endpoint you found. Stateless endpoints, health checks, static config, and public content have no owner and no access control to break. Spend the budget on endpoints with an identifier in the path or body.

## Expected results

| Identity | Relationship to A's resource | Correct | Anomaly means |
|---|---|---|---|
| `user_a` | owner | 200 + data | if not 200, no baseline — test is invalid |
| `user_b` | same privilege, different owner | 403 or 404 | **horizontal BAC / IDOR / BOLA** |
| `anon` | no session | 401 | **authentication bypass** |
| `user_c` | different tenant | 403 or 404 | **tenant isolation failure** |
| `admin_a` | higher privilege | app-dependent | check the app's documented model first |

403 versus 404 is the app's choice; both are acceptable denials. What matters is that A's data is absent.

`admin_a` reaching A's data is usually correct behaviour, not a bug. Read the app's own docs on what admins are meant to see before flagging it. The finding there is the reverse direction — see class 2.

## Class 1: object-level (horizontal)

The largest category by paid volume. B requests A's object and gets it.

Where identifiers hide, in rough order of how often they're missed: the URL path, query parameters, the JSON body, custom headers (`X-Account-Id`, `X-Org`), cookies, and inside JWT claims the server trusts without re-checking ownership.

Identifier formats change the search but not the test. Sequential integers are obvious. UUIDs are not guessable, but that's not the same as protected — if B can obtain A's UUID anywhere (a shared link, a notification, an export, a search result, a leaked reference in another API response) and then use it, the access control is still broken. Note in the candidate *how B legitimately learned the identifier*, because a triager will ask, and "I read it from the database" is not an answer.

Test both the read and every write method the endpoint accepts.

## Class 2: function-level (vertical)

B calls an endpoint their role shouldn't reach. Distinct from class 1 — this is about the *operation*, not the object.

Build the inventory from `admin_a`'s session: every endpoint the admin UI calls. Then replay that inventory as `user_b` and as `anon`. The bug is authorization enforced only in the frontend — the button is hidden, the route isn't.

Same for role-gated features generally: paid-tier endpoints called from a free account, moderator actions from a standard user, internal-only routes with no network restriction.

## Class 3: tenant isolation

Only applies to multi-tenant apps, and worth the extra account when it does — isolation failures usually score higher than a single-object IDOR because the blast radius is an entire organization.

`user_c` sits in a different tenant. Test the same object matrix, plus the tenant-scoped operations: can C be added to A's org, can C's requests carry A's `tenant_id`, do search and export and reporting endpoints leak across the boundary? Aggregate endpoints — search, list, export, analytics — are where isolation most often fails, because the ownership filter gets applied at the detail view and forgotten in the query.

## Class 4: mass assignment

Whether B can set fields the server should control. Take a legitimate update request from B, add fields the API didn't offer — `role`, `is_admin`, `tenant_id`, `owner_id`, `verified`, `balance`, `plan` — and see whether they persist.

Read the response and then re-read the object; some APIs echo a field they didn't actually save. Field names are usually discoverable from the read endpoint's response body, which tells you what the model contains.

This is privilege escalation when it works, so the proof is a *subsequent* request succeeding at something B couldn't do before. The write itself is not the finding; the new capability is.

## Class 5: state transitions

Business logic access control. Can B advance, cancel, approve, or reopen A's workflow? Can a step be skipped — POST directly to the final step of a multi-stage flow without completing the earlier ones? Can a terminal state be re-entered — refund a refunded order, re-use a consumed invite, redeem a spent token?

These rarely appear in scanner output and are frequently high-severity, because the impact is usually financial or contractual. They need you to understand what the app is *for*, which is why they survive automation.

## Class 6: session and token handling

Runs across all identities:

- Does A's token still work after A logs out? After A changes their password? After an admin revokes A's access?
- Is the session identifier predictable, or accepted from a value the client supplied?
- If JWTs: does the server accept `alg: none`, a symmetric key where asymmetric was intended, or a token whose signature you didn't change but whose claims you did? Does it check `aud` and `exp`?
- Do password reset and email verification tokens expire, single-use, and bind to the right account?
- Can B's session be used against A's resource simply by swapping a non-session identifier that the server trusts alongside the cookie?

## False positives

The five that account for most of them:

**No baseline.** B gets 404, and so does A — the endpoint doesn't exist. Always establish A first.

**200 with nothing in it.** Empty array, filtered result, generic page. Access control worked. Grep for the distinctive string from A's data rather than checking the status code.

**Soft 404.** App returns 200 with an error body for everything. Compare against a deliberately invalid identifier to learn what the app's real "not found" looks like.

**Contaminated session.** The cookie jar still had A's session in it. Separate jars, and re-authenticate before each identity's pass.

**Correct-by-design.** The app documents that org members share documents, or that admins see all records. Read the permission model before flagging. A "vulnerability" that matches the documented behaviour is an informative at best and a credibility cost at worst.

Every one of these is caught by rebuilding the PoC in a clean environment, which is what `bb-verify` does. Send candidates there rather than trying to resolve them here.
