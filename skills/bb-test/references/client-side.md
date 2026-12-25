# Client-side

Everything whose vulnerable code runs in the victim's browser. Grouped separately from injection because the proof standard is different: a payload reflected in a response body is not a finding, and the only thing that settles it is whether the browser *executed* it.

```bash
bbhunt browse <eng> dialog '<url with payload>'
```

That drives a real Chromium, loads the URL, and reports whether a dialog fired. A reflection with no dialog is a candidate, not a finding, and `bb-verify` will discard it — so discard it first.

Contents:

- [1. Reflected and stored XSS](#1-reflected-and-stored-xss)
- [2. DOM XSS](#2-dom-xss)
- [3. postMessage](#3-postmessage)
- [4. Prototype pollution](#4-prototype-pollution)
- [5. Client-side path traversal and request forgery](#5-client-side-path-traversal-and-request-forgery)
- [6. CSRF](#6-csrf)
- [7. CORS](#7-cors)
- [8. Cache poisoning and cache deception](#8-cache-poisoning-and-cache-deception)
- [9. Clickjacking, and when it counts](#9-clickjacking-and-when-it-counts)
- [Proof and reporting](#proof-and-reporting)

## 1. Reflected and stored XSS

The mechanical part is well covered by tooling — `dalfox` on the parameter list, and the encodings in `$BBHUNT_SHARE/PayloadsAllTheThings/XSS Injection/`. What tooling misses:

- **Context.** Find where the input lands — HTML body, attribute, inside a `<script>`, inside a URL attribute, inside a JSON blob later parsed, inside an event handler — and build the payload for that context. The generic payload fails in five of those six.
- **Sinks that are not the obvious parameter.** A header reflected into the page (`Referer`, `User-Agent`, `X-Forwarded-Host`), a filename, an error message, a value that round-trips through an API and renders in an admin panel.
- **Stored XSS in fields nobody thinks of**: display name, organisation name, invoice description, filename, custom field labels, webhook URLs, the `alt` text of an uploaded image, SVG file contents.
- **Where it renders matters more than that it renders.** A stored payload in your own profile that only you see is self-XSS and worth nothing. The same payload rendering in an admin's user list, in a shared document, in an exported report, or in a support agent's ticket view is a serious finding. Trace the field to every place it is displayed — that is the same "how many features touch this data" question as `logic-bugs.md` §7.

With a strict CSP, look for the bypass before giving up: a `script-src` with `unsafe-eval`, a JSONP endpoint on an allowed origin, an allowed CDN hosting a vulnerable library version, `strict-dynamic` with an injectable script loader, or a missing `base-uri`.

If a WAF answers 403 on payloads and 200 on the same request clean, follow `bb-operate` — three encoding attempts, then record `blocked-by-waf` on the candidate and move on.

## 2. DOM XSS

No server involvement, so it does not appear in any response body and server-side scanners never see it. The bundle is the source of truth, and `bbhunt js <eng>` pulls it down and extracts the endpoint and parameter strings.

Sources: `location.href`, `location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` data, `localStorage`, `sessionStorage`, and any of these read by the router.

Sinks: `innerHTML`, `outerHTML`, `document.write`, `eval`, `Function`, `setTimeout`/`setInterval` with a string, `location` assignment, `element.src`/`href`, jQuery `$()` and `.html()`, `insertAdjacentHTML`, and framework-specific escapes — `dangerouslySetInnerHTML` in React, `v-html` in Vue, `bypassSecurityTrust*` in Angular.

The fragment (`#…`) is the highest-yield source and it never reaches the server, so it is invisible in logs and in archive URLs. Test every route the SPA has for fragment-driven behaviour.

Client-side template injection is the framework variant: `{{7*7}}` or `${7*7}` in a value that a template engine later evaluates in the browser. If `49` renders, follow the framework's sandbox-escape chain.

**Redirect-sanitizer bypass via non-special URL scheme.** A specific, reliable bypass for the common pattern "take the redirect/`next`/`return` parameter, parse it, strip the scheme and host, trust the remaining path as relative." The sanitizer typically looks like:

```javascript
const u = new URL(value, "https://target.com");
if (!u.pathname.startsWith("//")) return u.pathname + u.search;
return "/app/home";
```

This assumes stripping the parsed scheme makes the rest inert. It doesn't, because the WHATWG URL parser treats any scheme outside its "special" list (`http`, `https`, `ws`, `wss`, `ftp`, `file`) as opaque, and dumps everything after the colon into `.pathname` verbatim — including a second, active scheme:

```javascript
new URL("lol:javascript:alert(1)", "https://target.com")
// → { protocol: "lol:", pathname: "javascript:alert(1)" }
```

The sanitizer sees a `pathname` that doesn't start with `//`, blesses it as a safe relative path, and hands it to a navigation sink (`location.href`, `location.assign`) which re-parses the string under normal URL-bar rules and executes it as a `javascript:` URI.

Detection: substitute any non-special scheme in front of the real payload on every parameter that reaches a redirect/return sanitizer — `lol:javascript:...`, `foo:javascript:...`, `x:data:text/html,...`. Confirm in console first: `new URL(candidate, origin).pathname` should equal your embedded payload. Then send it to the real parameter and confirm via `bbhunt browse <eng> dialog`, not by reading the response body — this bug is invisible server-side and only exists at the sink.

**Payload construction once a keyword filter blocks the obvious form.** A WAF or denylist in front of the parameter commonly blocks literal `alert`, `(`, `)`, `<`, `>`, `data:`, `onerror=` but doesn't normalize before matching. Useful primitives, roughly in order of how often they clear a filter:

- String concatenation to build a blocked word at runtime (`'dat'+'a:'`).
- Hex/unicode escapes in place of the literal character (`\x3c` for `<`).
- A `javascript:` URL whose expression evaluates to a **string** gets rendered by the browser as an HTML document (completion-value semantics) — so `javascript:'<script src=...></script>'` loads a script without a single `<script>` tag ever appearing in the sent request, because the tag only exists in the evaluated completion value.
- A remote or `data:` URL as the script source moves the actual exploit code out of the filtered parameter entirely — only a short loader has to pass the filter.

Test each blocked token individually against the filter before assuming the whole payload needs rebuilding — usually two or three words are doing all the blocking, and the WAF rarely decodes the same way the sink does.

## 3. postMessage

Under-tested because it requires reading the listener, and worth the reading.

Find listeners in the bundle: `addEventListener("message"`. For each, ask two questions.

**Does it check the origin?** A handler with no `event.origin` check, or one comparing with `indexOf`/`startsWith`/a regex without an anchor, accepts messages from any page. `evil.com` matching a check for `.startsWith("https://target.com")` is `https://target.com.evil.com`.

**What does it do with the data?** If it reaches a sink from §2, that is DOM XSS driven from any origin. If it writes to `localStorage`, sets a token, or triggers a privileged action, that may be worse than XSS.

The mirror side: does the app **send** sensitive data by `postMessage` with `"*"` as the target origin? A token posted to `"*"` is readable by any frame that can get itself into the frame tree.

## 4. Prototype pollution

Two halves, and the finding needs both.

**The pollution** — a merge, clone, or query-string parser that copies `__proto__`, `constructor.prototype`, or `prototype` keys onto `Object.prototype`. Test with `?__proto__[test]=polluted` and variants, then check `Object.prototype.test` in the console via `bbhunt browse`.

**The gadget** — somewhere in the app or a library that reads an unset property and does something with it. Without a gadget, pollution is a curiosity; with one it is XSS or worse. Common gadgets live in template engines, sanitiser configuration, option objects passed to `fetch`, and script-loading helpers.

Report the chain. "Prototype pollution is possible" alone is usually closed as informational, and it is a fair close.

Server-side prototype pollution is the same idea against a Node backend, detectable through behaviour changes in the response — treat it as injection, not client-side.

## 5. Client-side path traversal and request forgery

The SPA builds a URL from something you control and then calls it with the user's session attached.

If a value you supply lands in the *path* of a `fetch`, `../` segments in it can redirect the request to a different endpoint of the same API — with credentials, and initiated by the victim's own page. Combined with an endpoint that accepts `GET` for a state change, or with a JSON-swallowing response reflected somewhere, this becomes a real chain.

Look for: `fetch(\`/api/v1/${userValue}/…\`)`, route parameters interpolated into request paths, and any client-side redirect built from `location.search`.

Also check whether an attacker-controlled value can set the *origin* of the request — that is client-side SSRF, and it usually means the token goes to your host.

## 6. CSRF

Frequently over-reported and frequently misjudged in both directions.

Confirm all of these before it counts:
1. The action changes state and matters.
2. The session is carried automatically (cookie, not a header the page must set).
3. There is no anti-CSRF token, **or** the token is not validated, is reusable across accounts, is accepted when absent, or is accepted when empty.
4. `SameSite` does not already prevent it. Modern defaults (`Lax` when unset) block cross-site `POST` — so a plain form-POST CSRF is dead on a modern browser unless the cookie is explicitly `SameSite=None`, or the action is reachable by `GET`, or the request is same-site via a subdomain you control through another bug.

Point 4 is the one that decides most of these. Check the actual `Set-Cookie`.

Worth checking beyond the classic form: `GET` requests that change state, JSON endpoints accepting `text/plain` or `application/x-www-form-urlencoded` (which needs no preflight), and login CSRF where forcing the victim into *your* account causes their subsequent activity to land in it.

## 7. CORS

The interesting misconfigurations, in order of value:

- **Origin reflected with `Access-Control-Allow-Credentials: true`** — any origin can read authenticated responses. This is the serious one. Test with an arbitrary `Origin` and check *both* headers in the response.
- **`null` origin allowed with credentials** — reachable from a sandboxed iframe, so it is exploitable.
- **Sloppy suffix/prefix matching** — `target.com.evil.com` or `eviltarget.com` accepted. Test a few shapes rather than assuming.
- **A wildcard subdomain trusted** where any subdomain has an XSS or a takeover — that is the chain that makes it real.

`Access-Control-Allow-Origin: *` **without** credentials is not a finding on public data. Check before reporting.

## 8. Cache poisoning and cache deception

Both need care: poisoning a shared cache affects other users, which puts an over-enthusiastic test on the wrong side of "no impact on real users".

**Poisoning.** Find an unkeyed input that changes the response — `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, a header the framework honours — and confirm the response is cacheable. Prove it with a **cache buster** in the URL (`?cb=<random>`) so the poisoned entry is one only you will ever request. That is a complete proof and it harms nobody. Never poison a live, un-busted path.

**Deception.** A URL that the origin treats as the authenticated page but the cache treats as a static asset: `/account/settings/x.css`, `/account%0a.js`, `/account;.css`. If the cache stores the authenticated response, the next requester gets someone's page. Test with your own account and confirm by fetching the same URL logged out — if you see your own data, it is confirmed, and no other user was involved.

Stop at the first confirmed instance. Do not enumerate more paths once the class is proved.

## 9. Clickjacking, and when it counts

Missing `X-Frame-Options`/`frame-ancestors` on its own is not a finding and `bb-verify` will drop it.

It counts when a **framed page has a single-click privileged action with no confirmation** — delete account, transfer ownership, grant access, approve a payment, connect an OAuth app. Then it is a real finding and the PoC is a page framing it with the button positioned. If the sensitive action requires typing, re-authentication, or a confirmation dialog, it does not count.

## Proof and reporting

**Execution, not reflection.** For anything in §1–§4, the evidence is a dialog from a real browser:

```bash
bbhunt browse <eng> dialog 'https://target/path?q=<payload>'
bbhunt browse <eng> shot 'https://target/path?q=<payload>'   # screenshot for the report
```

`alert(1)` — or better, `alert(document.domain)`, which shows the executing origin and settles "but that's a different domain" in one screenshot. Never a payload that exfiltrates, persists, or touches another user's session. `proof-standards.md` is the authority.

**Say who sees it.** Client-side impact is entirely about the audience. State plainly: does the payload execute for the attacker only (self-XSS, worth nothing), for anyone with a link (reflected), for every viewer of a shared object (stored), or for an administrator (stored, high). Trace it and say which.

**Check what the compromise actually hands you.** Not every XSS result is equal even at the same "who sees it" tier. If the origin exposes a long-lived bearer/API token to page JavaScript — via a bootstrap/profile endpoint, a JS global, or readable storage — rather than relying only on an `HttpOnly` session cookie, that changes the finding materially: the stolen credential is replayable outside the browser entirely (`curl` with the bearer header), which sidesteps `SameSite`, `HttpOnly`, and even CSP, because none of those protect a credential the app handed to its own script. Confirm by requesting the profile/bootstrap endpoint from within the proof and checking whether the response includes something that still authenticates when replayed from a plain HTTP client — not a browser — in a later, separate request. State this explicitly in the report: "the exposed token is accepted as a bearer credential outside any browser session" is a stronger and more specific severity argument than "cookies can be stolen." If the account also exposes a credential-binding/add-login endpoint, see `auth-flows.md` §9 — that's the chain that turns this kind of token theft into a permanent account takeover rather than a session hijack.

**Clean up stored payloads.** If you stored something, remove it and record both the storing and the removal in `artifacts.md`. A test payload left rendering in a production admin panel is a real problem you created.
