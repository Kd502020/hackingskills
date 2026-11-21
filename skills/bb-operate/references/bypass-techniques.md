# Bypass techniques — the fuller ladder

Companion to the WAF bullet in `bb-operate/SKILL.md`'s "when something breaks" table. That entry says try PayloadsAllTheThings encodings, a different parameter position, a different content type, three attempts, then record `blocked-by-waf` and move on. This file is what to try across those three attempts, and in what order, before you give up on a payload that should work.

Fingerprint the vendor first — a Cloudflare-specific trick wasted against Incapsula is a wasted attempt, and you only get three before `bb-session`'s discipline says stop and record it.

## Classify the block first

Not every 403 is a WAF, and not every WAF block looks like a 403.

- **Hard 403 from the origin**: consistent, same body regardless of payload shape, present even for completely benign requests to that path — likely real access control, not an intermediary. That's `bb-test`'s territory, not this one.
- **Soft-block**: a `200` (or `403`) with a body that doesn't match the app's normal error pages — a vendor block page, a reference ID, a CAPTCHA challenge in the body. **A 200 with a block body is still a block** — don't log it as "endpoint reachable" without reading the body.
- **401/500 as progress**: a payload that previously got silently dropped (connection reset, blank 403) now producing a 401 or 500 often means the filter was satisfied and the request reached the app, which then rejected it for its own reasons. A changed error class is information, not still-blocked.

## Fingerprint the vendor

| Signal | Vendor |
|---|---|
| `cf-ray` header, `cf_clearance` cookie, "Attention Required! Cloudflare" body | Cloudflare |
| `x-amzn-RequestId`, `awselb` cookie, generic unbranded "Request blocked" | AWS WAF / CloudFront |
| `X-Iinfo` header, Incapsula-branded page, `visid_incap_*` cookie | Imperva/Incapsula |
| `BIGipServer*` cookie, F5-branded page | F5 ASM |
| `X-Sucuri-ID`, Sucuri-branded page | Sucuri |
| Generic Nginx 403, no app-specific body | Possibly a bare rule, not a commercial WAF — try the simplest bypasses first |

## The ladder, cheapest first

1. **Header spoofing** — `X-Forwarded-For`, `X-Originating-IP`, `X-Remote-IP`, `X-Client-IP`, `True-Client-IP` set to `127.0.0.1` or an RFC1918 range. Some rulesets exempt what they treat as internal.
2. **Path tricks** — trailing slash/dot, double slashes, case variation on case-insensitive backends, single-letter URL-encoding, path parameter injection (`/admin;x=1`), encoded traversal that normalizes back to the same path differently at filter vs. app.
3. **Method tampering** — `X-HTTP-Method-Override: POST` on a GET, or the alternate verbs directly (PUT/PATCH/DELETE) against a rule written only for POST.
4. **Encoding stacking** — double URL-encoding, mixed-case percent-encoding, Unicode normalization tricks, UTF-8 overlong encoding.
5. **Content-type confusion** — the same parameters as `multipart/form-data` instead of JSON or urlencoded, or vice versa. Many rulesets inspect one content-type thoroughly and barely touch others.
6. **Charset confusion** — `charset=UTF-7` can let the WAF and the app decode the same bytes differently.
7. **Chunked transfer-encoding** — splits the payload across chunks, defeating a filter that inspects only the first N bytes of a body.

## SQLi specifically: sqlmap tamper scripts, not hand-rolled encoding

When the blocked payload is SQLi, `sqlmap --tamper` is faster than hand-crafting the above:

| Tamper script | Does | Useful against |
|---|---|---|
| `space2comment` | Spaces → inline comments | Generic space-based filters |
| `charencode` | URL-encodes the whole payload | Generic |
| `randomcase` | Randomizes keyword case | Case-sensitive regex filters |
| `versionedmorekeywords` | Wraps keywords in MySQL version-comment syntax | MySQL, Cloudflare/ModSecurity |
| `modsecversioned` | ModSecurity-specific version-comment wrapping | ModSecurity / AWS WAF (often ModSecurity-based) |
| `apostrophemask` | Replaces `'` with its fullwidth UTF-8 equivalent | Quote-character signature filters |

Chain several (`--tamper=space2comment,charencode,randomcase`) rather than relying on one.

## When a bypass lands

Ask whether the bypass itself is the reportable finding (a WAF rule meant to block this class failed) or just the access method, with the real finding being whatever the payload achieves once past it. Usually both are worth a line — note the bypass as a contributing factor rather than a separate submission, unless the program explicitly scopes WAF-bypass as its own class.

## When it doesn't

After three attempts per `bb-operate`'s own cap, record `blocked-by-waf` in the candidate and move on — this is `bb-session`'s 45-minute rabbit-hole rule applying. The block may be doing exactly its job, and a WAF holding is coverage, not a gap.
