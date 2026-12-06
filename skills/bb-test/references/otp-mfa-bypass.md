# OTP/2FA verification bypass — technique checklist

Companion to `auth-flows.md` §7, not a replacement for it. That file covers the
*structural* MFA bypasses (intermediate token used pre-factor, enrolment
before verification, removal without re-auth, side doors that skip the
factor entirely). This file is the mechanical checklist to run against the
verification endpoint itself once you're at that step — specific requests
to try, in order of how often they actually land.

Same ground rules as everywhere else in `bb-test`: only your own two
accounts (A, B), stop at proof, no real brute-force campaigns regardless of
how a technique below is phrased. Where a technique below describes
"sweep the full code space," that is **out of scope here** — it's a
credential attack dressed as a bypass. Demonstrate the *absence of a
control* with a handful of deliberately wrong codes against your own
account, the same restraint `auth-flows.md` §7/§8 already establishes, and
stop there.

## 1. Client-trust failures — the server issued the verdict, check who enforces it

The verification endpoint's job is to tell the app whether the code was
right. A lot of implementations get this backwards: the *frontend* decides
whether to proceed, and the backend response is advisory. Three ways to
catch this with Burp:

- **Response swap.** Intercept the failed-verification response for a
  wrong code, and replace it with a success response captured earlier from
  a legitimate verification on your own account. If the frontend advances
  on the swapped body, the decision was never re-checked server-side on
  the page that matters next.
- **Field tampering.** Flip individual fields in the response body:
  `success`, `verified`, `is_verified`, `otp_valid`, `status`,
  `mfa_required`, `error`, `authenticated`. Same principle — if the next
  page trusts the field instead of a server-issued session state, that's
  the bug.
- **Status code tampering.** Change a `401`/`403` to `200 OK` on the same
  response. Some frontends gate purely on HTTP status rather than body
  content; this is the cheapest version of the same test.

All three are read-only on your own session — no second account needed,
and they take one intercepted request each.

## 2. Input handling — type confusion on the code field

Try these against your own verification request, varying whether it's
form-encoded or JSON (some apps validate one path and not the other):

- Empty string, `null`, or the field omitted entirely.
- JSON type confusion: array, boolean, empty array `[]`, empty object
  `{}`, or a nested object in place of the expected string/int.

The hypothesis is loose server-side validation (`if (otp)` style checks
that pass on anything truthy, or a deserializer that coerces unexpected
types instead of rejecting them) rather than a working guess.

## 3. Leakage in the generation response

Before touching verification at all, re-read the response from the
endpoint that *issues* the code (`POST /otp/send` or equivalent) for your
own account. Check JSON fields and any debug/trace fields for the code
itself — a surprising number of implementations leave this in non-prod
response payloads that didn't get stripped for production, or behind a
debug flag the client can still set.

## 4. Identifier mismatch — keep the code, swap what it's supposedly for

The verification request usually carries both the code and an identifier
(phone number, email, user ID) saying what it's verifying. Keep a valid
code from your own flow, then submit it with a *different* identifier in
the same request — your own second identifier if the flow is phone/email
based (account B's number, say), not a stranger's. This tests whether the
server actually binds the code to the identifier server-side, or just
checks "is this a code this session issued recently" regardless of which
field the code was meant for.

## 5. Reuse and concurrency — both only ever against A and B

- **Cross-account reuse.** Submit the code issued to account A's
  verification request into account B's verification request. Tests
  whether the code is bound to the session/account that requested it, or
  just checked against a global or time-windowed valid set.
- **Race condition.** Using the same parallel-request technique as
  `race.md`/`bbhunt race`, submit the same valid code against A's and B's
  verification requests simultaneously (Burp's "send in parallel," or
  `bbhunt race` if the harness supports it for this endpoint). Checks
  whether a single-use code can double-verify under concurrent load — a
  TOCTOU gap in the "has this code been consumed" check.
- **Cross-flow reuse.** A code issued for a lower-sensitivity action
  (email verification, phone verification) submitted into a
  higher-sensitivity one (password reset, 2FA login). Different flows
  sharing one code-generation/validation path without checking which flow
  issued the code is a real, common gap — and a much stronger finding than
  either flow tested alone, because it demonstrates the low-friction path
  as a bypass for the high-friction one.

## 6. Side doors into the verification step itself

- **Referer/Origin spoofing on a legacy multi-step flow.** If the app's
  server-side logic infers "the user already passed step N" from the
  `Referer`/`Origin` header pointing at the verify page, rather than a
  server-issued state flag, setting those headers on a request that skips
  the actual verification call can walk straight past it. Check for this
  specifically on anything that looks like an older, multi-page flow
  rather than a single SPA call.
- **Alternate entry points bypassing the same policy.** `auth-flows.md`
  §7 already covers "remember this device," SSO, and the mobile app as
  structural side doors. Add to that list: deprecated API versions
  (`/api/v1/login` next to a newer `/api/v2/login` that actually enforces
  MFA), and GraphQL mutations that authenticate independently of the REST
  login flow. `bbhunt api` surfaces both — check whether an older or
  parallel endpoint reaches an authenticated state without the factor at
  all.
- **JWT MFA claims.** If the intermediate or final token is a JWT, decode
  it and look specifically for MFA-related claims — `otp_verified: false`,
  `scope: pre_auth`, or similar — then apply the general JWT techniques in
  `auth-flows.md` §4 (`alg: none`, unsigned payload, claim edited without
  re-signing) against that specific claim. This is the same JWT work
  already in scope, just pointed at the claim that gates the second
  factor specifically.

## What's already covered elsewhere — don't duplicate it here

- The intermediate-token-before-the-factor bug, enrolment-before-
  verification, factor removal without re-auth, backup-code handling, and
  "no attempt limit" as its own finding — all in `auth-flows.md` §7.
  Don't re-test these from this file; go there.
- General JWT manipulation technique — `auth-flows.md` §4. This file only
  adds where to look for MFA-specific claims.
- Rate-limit absence as a finding, and the restraint around demonstrating
  it without running an actual attack — `auth-flows.md` §8.
