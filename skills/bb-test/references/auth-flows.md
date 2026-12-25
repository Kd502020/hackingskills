# Authentication, sessions, and federated identity

A02 and A07 in one place, because in practice the bug is rarely "the password check is weak" — it is that some path around the password check exists. Registration, reset, SSO, token refresh, account linking, and the second factor are each a way to arrive authenticated, and they are written at different times by different people.

Everything here is testable against your own accounts. Nothing here requires guessing anyone's credentials, and credential attacks are out of scope: no brute force, no stuffing, no use of credentials found anywhere. Those tools are in the deny list and this file never asks for them. What you are testing is whether the *mechanism* can be walked around — which is a design question, provable in a handful of requests.

Contents:

- [The method](#the-method)
- [1. Registration and account linking](#1-registration-and-account-linking)
- [2. Password reset](#2-password-reset)
- [3. Session lifecycle](#3-session-lifecycle)
- [4. JWT and self-contained tokens](#4-jwt-and-self-contained-tokens)
- [5. OAuth and OIDC](#5-oauth-and-oidc)
- [6. SAML](#6-saml)
- [7. Multi-factor](#7-multi-factor)
- [8. Rate limiting and lockout, honestly](#8-rate-limiting-and-lockout-honestly)
- [9. Credential binding and account-linking abuse](#9-credential-binding-and-account-linking-abuse)
- [Reporting](#reporting)

## The method

Enumerate every way to become authenticated, then test each independently. For a typical SaaS:

password login · SSO · magic link · password reset · invitation acceptance · API key · OAuth token exchange · refresh token · "remember me" · mobile session · impersonation

Each is a door. The security of the front door tells you nothing about the others, and the ones added later — SSO, magic links, impersonation — have had the least scrutiny.

Record the list in `app-model.md`. Then for each: what does it verify, what does it issue, how long does it last, and what invalidates it?

## 1. Registration and account linking

- **Pre-registration takeover.** Register with the email of an account that does not exist yet; when the real owner later joins by SSO, does the provider link to your unverified account or create a new one? Linking silently on matching email is the bug, and it is common.
- **Unverified email with full access.** How much works before the address is confirmed? If the answer is "everything", verification is decorative.
- **Email normalisation mismatch.** `user@x.com`, `USER@x.com`, `user+tag@x.com`, `user@x.com.` and unicode-normalising variants. If registration treats them as distinct but a later lookup treats them as the same, one account can act as another. Also test the sub-address form against invitation flows: an invite issued to `user@x.com` accepted by `user+a@x.com`.
- **Domain-based auto-join.** Products that auto-add anyone with a company domain to that company's workspace. Register with a subdomain-ish or lookalike variant and see what the matcher accepts.
- **Account linking without re-authentication.** Can you attach your OAuth identity to a session you did not fully authenticate?
- **Registration overwriting an existing account** — re-registering an existing email that resets its password or its role rather than erroring.

A related but distinct bug lives one step later in the account's life, after registration — see §9 for adding a *new* login method to an account that already has one, authorized by a token alone.

## 2. Password reset

Historically the richest area in this file, because the reset token is a credential issued by the application itself.

- **Host header poisoning.** If the reset link is built from the request's `Host`, `X-Forwarded-Host`, or `X-Forwarded-Server`, the email arrives pointing at your domain. Test by sending a reset for *your own* account with the header set and reading the link in your own inbox. That is a complete proof and it never touches another user.
- **Token in a referer.** If the reset page loads any third-party resource, the token leaks in `Referer`. Load the page and look at the outbound requests.
- **Token predictability.** Sequential, timestamp-derived, or short. Request several for your own accounts and compare — the comparison is the test, not a guessing campaign.
- **Token not invalidated**: after use, after expiry, after a second token is issued, after the password is changed another way, or after the email address changes.
- **The account is taken from the request, not the token.** `POST /reset {"token": "<yours>", "email": "<theirs>"}` or a `user_id` alongside the token. Test with your own two accounts: token from user_a, identifier of user_b.
- **Reset does not terminate other sessions.** After a reset, is a session established before it still valid? For a user resetting *because* they were compromised, that is the whole point of the reset.
- **User enumeration** via differing responses or timing between known and unknown addresses. Low on its own; include it as supporting detail rather than as a headline.

## 3. Session lifecycle

- **Fixation.** Does the session identifier change on login? Capture it before and after.
- **Invalidation.** After logout, replay the old token against an API endpoint — not the web UI, which may simply have dropped the cookie client-side. Same after password change, after a role change, after being removed from an organisation.
- **Concurrent sessions**, and whether the account's session list (if it has one) can be manipulated to kill someone else's.
- **Cookie flags** — `Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`. Individually informational; report as one consolidated finding, and only headline them if `Domain` is set to a shared parent that a sibling host can read.
- **Privilege changes mid-session.** Downgrade user_b's role using user_a's admin session, then act as user_b with the session they already had. If the token carries the old permissions until it expires, that is a real window.
- **"Remember me"** — a long-lived token, often weaker than the session, sometimes derived from user data rather than random.

## 4. JWT and self-contained tokens

Decode first, always: `bbhunt js`/the bundle will tell you where the token lives, and the header names the algorithm.

- **`alg: none`.** Strip the signature, set the algorithm to `none`, keep the claims. Still accepted more often than it should be.
- **Algorithm confusion.** A token signed `RS256` re-signed `HS256` using the public key as the HMAC secret. Needs the public key, which is often at `/.well-known/jwks.json` — `bbhunt api` finds it.
- **Signature not verified at all.** Change one character of the payload and send it. This takes one request and answers the question completely.
- **`kid` injection** — path traversal or SQL in the key identifier, pointing verification at a file whose contents you can predict.
- **`jku`/`x5u` pointing at your own host** — if the server fetches its verification key from a URL inside the token, it will fetch yours. This is also an SSRF.
- **Claims the server trusts without re-checking**: `role`, `org`, `tenant`, `scope`, `sub`. The signature being valid does not mean the claim was authorized — a token legitimately issued to you with a `role` you edited *and re-signed* is a different bug from one where the server never re-derives the role from the database.
- **Expiry.** Is `exp` enforced? Is a very distant `exp` accepted at issue time?
- **Cross-tenant / cross-environment.** A token from the staging issuer accepted in production is a full compromise and worth checking explicitly.

## 5. OAuth and OIDC

Read `/.well-known/openid-configuration` first — `bbhunt api` retrieves it. It names the endpoints, the supported flows, and the response types, which tells you which of the following even apply.

- **`redirect_uri` validation.** The single most productive parameter here. Try: a subdomain of the registered host, an open redirect *on* the registered host (this is where an otherwise-worthless open redirect becomes account takeover), a path suffix, `@`-userinfo tricks, a trailing `#`, a different scheme, a localhost variant, and a registered-prefix-plus-extra-path. If the code lands anywhere you control, that is the takeover.
- **`state` missing or unvalidated** — CSRF on the callback, letting you link your identity to a victim's session or the reverse.
- **PKCE** — absent on a public client, or `code_challenge_method=plain` accepted, or the verifier not actually checked.
- **Authorization code reuse.** Exchange the same code twice.
- **Code substitution across clients** — a code issued for client A accepted at client B's token endpoint.
- **Implicit flow still enabled** when the app uses the code flow, leaving a token-in-fragment path alive.
- **Scope escalation** — request more scope than the UI ever asks for and see whether the consent screen or the token endpoint enforces the registered set.
- **The ID token treated as an access token**, or an access token accepted where an ID token is required.
- **Account linking by email claim** without verifying `email_verified`. Register an unverified address at a permissive provider matching a target account, log in via that provider, and the app links you in. Test with your own accounts on both sides.

## 6. SAML

Less common, worth checking properly when present because the failures are severe.

- Signature not verified, or verified on the assertion but not the response (or vice versa).
- **XML signature wrapping** — a second, unsigned assertion placed where the parser finds it and the verifier does not.
- Comment truncation in `NameID` (`admin@x.com<!---->.evil.com`) where the XML parser and the string comparison disagree.
- Assertion replay — no `NotOnOrAfter` enforcement, no one-time-use tracking.
- `Destination` / `Audience` unchecked, letting an assertion for another service provider be replayed here.
- XXE in the assertion parser. Use `bbhunt oob` for the callback; a blind XXE with no callback is not a finding.

## 7. Multi-factor

Testing your own second factor is fine — the seed is in `.secrets/` and `bbhunt login` generates codes from it, which is the same act as opening your authenticator app. Testing whether the *mechanism* can be skipped is the goal.

- **The endpoint after the factor, called before it.** Log in with the password, get whatever intermediate token the app issues, and call an authenticated API with it. If the second step is enforced only by the UI advancing, the intermediate token is a full session.
- **Enrolment before verification** — can you register a new factor while holding a session that has not passed the existing one?
- **Removal** — can the factor be disabled with the password alone, or with no re-authentication?
- **Backup codes** — do they invalidate on use? Is the set regenerated on a reset? Are they returned in an API response after enrolment?
- **Alternative paths that skip it**: the mobile app, an API key, an old session, "remember this device" (is the device token bound to anything?), SSO, or password reset. If reset yields a logged-in session without a second factor, the factor is optional.
- **The verification response leaks the answer**, or the code is validated client-side, or the same code is accepted twice.
- **No attempt limit.** Report the *absence of a limit* — observed by a small number of deliberately wrong codes against your own account — and stop. Do not run a code-guessing campaign; that is a credential attack whatever the target.
- **Mechanical bypass checklist for the verification endpoint itself** — response/status-code tampering, input type confusion, OTP leakage on the generation response, identifier mismatch, cross-account and cross-flow code reuse, race conditions on single-use codes, and header-based side doors into legacy multi-step flows. See `references/otp-mfa-bypass.md` for the full checklist; same two-account, no-brute-force rules apply.

## 8. Rate limiting and lockout, honestly

`bb-session` and every program's rules put volumetric testing out of scope, and "no rate limit on login" is one of the most-rejected reports in bug bounty. So:

- The finding is *the absence of a control on a sensitive action*, demonstrated with a small number of requests — enough to show no throttling engaged, not enough to constitute an attack.
- It is worth reporting when the action is genuinely sensitive: a one-time code, a reset token, an invitation, a payment attempt, a per-account resource with real cost.
- It is worth much more when combined with something else in this file — an alias multiplier from `api-testing.md` §8, a code that never expires, a factor with no attempt cap.
- Report it as one finding with the mechanism, not as a headline severity on its own.

Lockout has the mirror problem: a lockout you can trigger against another account is a denial of service against that user, which means testing it against anyone but your own accounts is out of bounds. Trigger it on your own account, note that it can be triggered by an unauthenticated party knowing only an email address, and stop.

## 9. Credential binding and account-linking abuse

Distinct from §1: this is not about *linking* at registration time, it's about **adding a new authentication factor to an account that already has one**, mid-lifetime, and who gets to authorize that.

Apps commonly expose an "add a password" or "add login method" endpoint for accounts that started out SSO-only — the user signed up with Google, never set a password, and later wants one. The natural implementation issues this as: caller has a valid session/bearer token, body carries the new email+password, done. That's correct for the SSO-only case the developer had in mind, and wrong the moment the same endpoint is reachable by an account that *already* has another login method — because then "has a valid token" is the only thing standing between an attacker with a stolen token and a brand-new, attacker-chosen credential on someone else's account.

**What makes this a takeover rather than a credential add:**

- The newly bound email/password becomes the account's `primary` and/or password-recovery address, without an out-of-band confirmation (no email verification link, no re-auth).
- A subsequent change-email or change-password call accepts the password the attacker just set as `currentPassword`/`old_password` — so one weak step becomes a second, compounding one.
- The original login method (the victim's real SSO/social identity) can be unlinked using the token alone, with no re-authentication.
- Re-registering via the original provider afterward creates a **new, empty account** rather than recovering the old one, and there's no self-service path back in.

Any one of these alone is a real bug. All four together is a full, permanent, victim-unrecoverable account takeover from nothing more than a stolen bearer token — which is why this is worth testing even when your only token-theft vector elsewhere in the assessment felt low-severity on its own: this is the amplifier that turns it into the headline finding. See `client-side.md`'s proof/reporting section for the companion point about *how* a token commonly gets exposed to script in the first place.

**Test, on your own two accounts, same shape every time:**

1. Pull the full account-settings client code — including any source map still present (`//# sourceMappingURL`, an older unminified build) — and inventory every credential-mutation endpoint: add-login, link-identity, change-email, change-password, unlink/remove-provider. These are frequently undocumented in any schema because they were never meant to be called directly by a user.
2. For the add-login/add-password endpoint specifically: call it as user_a, with user_a's own valid token, targeting user_a's own account that already has another login method (not a fresh SSO-only signup — the SSO-only case is the one this endpoint is legitimately for). Confirm whether it's accepted with no current-password check.
3. Read back the account's login-method list before and after. Did the new credential become `primary` or the recovery address?
4. Try the change-email/change-password endpoints using the password you just added as the "current" one.
5. Try unlinking the original login method with the token alone.
6. If every step up to here succeeds, you have proven the full chain on your own account — stop there. Do not attempt any of this on an account you don't own; the moment it isn't your own token, this is Tier 3.

**Report it as a chain, not four separate findings.** The severity is in the combination — each step individually might be argued down on its own ("so what if you can add a login method"), but the chain from token → new primary credential → unlinked original → unrecoverable account is what a triager needs to see end to end. If some steps work and others are blocked (for example the add succeeds but change-email still demands the *original* password), say exactly which links hold and which don't — a partial chain with one link proven blocked is still a useful, honest report, and often still worth a lower-severity submission on its own.

## Reporting

Auth findings are severe and are still rejected for two predictable reasons.

**"That's the intended design."** Pre-empt it: state the intended behaviour with a citation from the product's own documentation or the provider's spec, then show the deviation. For OAuth and SAML the spec is a strong citation — "RFC 6749 §10.6 requires exact redirect URI matching" is hard to argue with.

**"You need the victim to do something."** Say exactly what interaction is needed and how plausible it is. A reset-poisoning that needs the victim to click a link in an email they requested is highly plausible; a takeover that needs the victim to visit a URL while logged in is plausible; one needing them to paste a token is not. Be honest about it — a well-bounded medium is accepted, an overclaimed critical is closed and remembered.

**Always prove with two accounts you own.** Every test in this file has a formulation that uses user_a and user_b and never touches a real user. If you find yourself needing a real account to prove something, that is Tier 3 — stop and write the question.
