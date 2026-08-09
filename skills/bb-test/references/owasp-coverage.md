# OWASP Top 10:2025 coverage map

Built against **OWASP Top 10:2025** (announced November 2025, finalized January 2026). Two things changed from 2021 that matter here: **SSRF was absorbed into A01 Broken Access Control**, and **Vulnerable and Outdated Components was expanded into A03 Software Supply Chain Failures**. If you're working from a 2021-era checklist, SSRF will look missing — it isn't, it moved.

Contents:

- [How to use a checklist](#how-to-use-a-checklist)
- [A01 Broken Access Control](#a01-broken-access-control)
- [A02 Security Misconfiguration](#a02-security-misconfiguration)
- [A03 Software Supply Chain Failures](#a03-software-supply-chain-failures)
- [A04 Cryptographic Failures](#a04-cryptographic-failures)
- [A05 Injection](#a05-injection)
- [A06 Insecure Design](#a06-insecure-design)
- [A07 Authentication Failures](#a07-authentication-failures)
- [A08 Software or Data Integrity Failures](#a08-software-or-data-integrity-failures)
- [A09 Logging and Alerting Failures](#a09-logging-and-alerting-failures)
- [A10 Mishandling of Exceptional Conditions](#a10-mishandling-of-exceptional-conditions)
- [Coverage tracking](#coverage-tracking)
- [Checklist sources](#checklist-sources)

## How to use a checklist

A checklist is a **coverage instrument, not a payload list**. Its job is to tell you what you haven't looked at yet. It is not a script to execute top to bottom.

This distinction is load-bearing, and it's supported by evidence rather than taste: teams building autonomous pentesting agents have A/B tested long technique playbooks against minimal prompts and found the long version produced marginally more candidate findings and *zero* additional confirmed ones. Technique recall is not the bottleneck. Knowing which technique is plausible *here*, given this application, is the bottleneck — and that comes from `app-model.md`, not from the checklist.

So: use `app-model.md` to decide which categories are plausible, use the checklist to make sure you didn't forget anything within those categories, and skip categories the model rules out. An app with no file upload doesn't need the file upload checklist walked.

Track what you tested and what you deliberately skipped. "Not applicable — no server-side template rendering" is a legitimate coverage entry and a better one than pretending you tested it.

---

## A01 Broken Access Control

**Rank 1, and it isn't close.** OWASP notes it affects virtually every tested application and now carries the highest number of mapped CWEs. For a bug bounty hunter this is where most of the money is, and it is the category least amenable to automation, because judging it requires knowing the intended permission model.

**Requires**: authenticated mode, at least two accounts. See `bac-matrix.md` for the full construction — this section is the OWASP framing, that file is the method.

Sub-areas:

| Area | What it is | Prerequisite from app-model |
|---|---|---|
| Object-level (IDOR/BOLA) | B reaches A's object | object table with owners |
| Function-level (BFLA) | B calls an operation their role forbids | roles table |
| Tenant isolation | cross-organization access | tenancy section |
| **SSRF** | server fetches a URL the user controls | trust boundaries — anything taking a URL |
| CORS misconfiguration | cross-origin reads of authenticated responses | — |
| Path traversal | file access outside intended root | anything taking a filename |
| Token manipulation | claims trusted without re-checking ownership | auth mechanism |
| Force browsing | admin routes reachable without a session | endpoint inventory |

**SSRF lives here now.** Test it as an access control question: can the user make the server reach a destination it shouldn't? The interesting targets are internal services and cloud metadata endpoints, and the interesting variants are the indirect ones — webhook configuration, URL import, PDF and screenshot renderers, image proxies, file-from-URL uploads, OAuth callback fetching, XML parsers, and any integration where you supply a hostname.

*Checklists*: HowToHunt `IDOR/`, `SSRF/`, `CORS/`, `Status_Code_Bypass/`, `API_Testing/`. OWASP WSTG "Authorization Testing" (WSTG-ATHZ). PortSwigger Academy access control and SSRF tracks. OWASP API Security Top 10 API1 (BOLA) and API5 (BFLA).

## A02 Security Misconfiguration

Moved from #5 to #2 in 2025 — continuous deployment without continuous review keeps opening exposure windows. Much of this is reachable unauthenticated, which makes it a good early pass, but it's also the most picked-over surface on any mature program. Prioritize assets recon flagged as **new**.

What to look at: default and leftover credentials, admin interfaces exposed to the internet, directory listing, debug mode and stack traces, verbose error pages, unnecessary HTTP methods, `.git` and `.env` and backup files, exposed `/actuator`, `/debug`, `/swagger`, `/graphql` introspection, permissive CORS, missing or misconfigured security headers, cloud storage buckets, subdomain takeover from dangling CNAMEs.

Two cautions. Missing security headers and clickjacking on non-sensitive pages are explicitly out of scope or accepted risk on a large share of programs — check the program page before spending time. And subdomain takeover is the one item here that's frequently a real, well-paid finding, so it's worth a dedicated pass.

*Checklists*: HowToHunt `Misconfigurations/`, `Subdomain_Takeover/`, `CORS/`, `Sensitive_Info_Leaks/`, `CMS/`. OWASP WSTG "Configuration and Deployment Management" (WSTG-CONF).

## A03 Software Supply Chain Failures

**New in 2025**, expanded from the old "Vulnerable and Outdated Components". OWASP reports it has the highest incidence rate of any category but very low CVE coverage — attacks are happening while scanners lack signatures.

Be honest about what's reachable from black box. Most of this category — build pipeline compromise, dependency confusion in the vendor's internal registry, malicious commits — is not testable from outside and is usually out of scope. What *is* testable:

- Client-side dependencies with known CVEs, read from the bundle
- Outdated server-side components identifiable from version disclosure, where a public exploit exists and the program accepts CVE reports (many don't — check)
- Broken link hijacking: the app loads a script, font, or resource from a domain that's expired or a package name that's unclaimed
- Abandoned or unclaimed npm/PyPI package names referenced by the app
- Exposed CI configuration, build artifacts, or dependency manifests

Version-based reporting without a demonstrated exploit is a common cause of rejected reports. If the finding is "you run version X and X has a CVE," you need to show the vulnerable code path is actually reachable, or expect it closed as informative.

*Checklists*: HowToHunt `BrokenLinkHijacking/`, `CVES/`, `Web_Source_Review/`. OWASP Dependency-Check for the concept; the reachability question is yours to answer.

## A04 Cryptographic Failures

Renamed from 2021's "Sensitive Data Exposure" to name the root cause rather than the symptom. From black box you're looking at observable crypto weakness, not at reading source.

Testable: TLS configuration and downgrade, sensitive data sent over cleartext channels, secrets in URLs (where they land in logs, referrers, and history), predictable or low-entropy tokens for password reset and invitations, weak or absent signature verification on JWTs and SAML assertions, sensitive data in client-side storage, encrypted values the client can influence, padding oracles where an error distinguishes bad padding from bad content, ECB-mode patterns visible in ciphertext.

Token entropy is the most productive item here for a hunter and the most commonly skipped: collect a few hundred reset or invite tokens and look at their structure before assuming they're random.

*Checklists*: HowToHunt `JWT/`, `SAML/`, `Sensitive_Info_Leaks/`. OWASP WSTG "Cryptography" (WSTG-CRYP) and "Session Management" (WSTG-SESS).

## A05 Injection

Still fundamental, now at #5. XSS lives in this category. The plausible sub-classes depend entirely on the stack in `app-model.md` — template injection needs a template engine, NoSQL injection needs a document store, and knowing which you're facing saves you most of the work.

Sub-classes: SQL and NoSQL injection, OS command injection, LDAP injection, XPath, SSTI, XSS in all three forms (reflected, stored, DOM), HTML injection, CRLF and header injection, XXE, GraphQL injection, ORM injection, and prompt injection where the app has LLM features that can act.

Two notes. Self-XSS is out of scope essentially everywhere unless chained into something. And **destructive payloads are out of scope everywhere** — proving injection means demonstrating the interpreter executed your input, not dropping a table or reading `/etc/shadow`. Prove and stop.

*Checklists*: HowToHunt `SQLi/`, `XSS/`, `SSTI/`, `XXE/`, `HTML_Injection/`, `Parameter_Pollution/`, `GraphQL/`, `WAF_Bypasses/`. OWASP WSTG "Input Validation" (WSTG-INPV). PortSwigger Academy has the best structured labs for each.

## A06 Insecure Design

Missing or ineffective control design — the flaw is in what was built, not how it was coded. **This is the highest-value category for a human hunter** and the one automation essentially cannot reach, because every request involved is well-formed and individually legitimate.

You can only test this with `app-model.md` in hand. The state machines section is the input.

What to look for: workflow steps that can be skipped or reordered, terminal states that can be re-entered (refund a refunded order, reuse a consumed invite, redeem a spent coupon), quantity and price manipulation, negative or overflow values in numeric fields, race conditions on limited resources (coupon redemption, balance withdrawal, seat allocation, invitation acceptance), trial and quota resets, referral and loyalty abuse, missing rate limits on operations with real cost, and any place the client is trusted to compute something the server should.

Race conditions deserve a specific mention: they're common, well-paid, and require concurrent requests rather than a payload — but keep concurrency small. Proving a race needs a handful of parallel requests, not a flood, and a flood is volumetric abuse.

**Read `logic-bugs.md` for this category** — it's the deep reference, and this is the category worth the most of your time.

*Checklists*: HowToHunt `Race_Condition/`, `Rate_limit/`, `Application_Level_DoS/` (read for the logic patterns, not for DoS testing), `Sign_Up_Functionality/`. OWASP WSTG "Business Logic Testing" (WSTG-BUSL) is the best structured source for this category.

## A07 Authentication Failures

Consistently productive, especially the account takeover chains. Which sub-areas apply comes straight from the auth mechanism in `app-model.md`.

Areas: credential stuffing and brute force protection, weak password policy, username enumeration through response or timing differences, session fixation, session not invalidated on logout or password change, predictable session identifiers, MFA bypass and enrolment flaws, OAuth flow issues (redirect_uri validation, state parameter, code reuse, account linking), SAML assertion handling, password reset token flaws (predictability, lifetime, single-use, host header poisoning of the reset link), email change without verifying the old address, and JWT handling (algorithm confusion, `alg: none`, key confusion, missing `aud`/`exp` checks).

Account takeover chains are usually the payday here — a single weak link is often low severity, but reset-token-predictability plus no-old-email-verification is a full ATO.

*Checklists*: HowToHunt `Account_Takeovers_Methodologies/`, `Authentication_Bypass/`, `Broken_Auth_And_Session_Management/`, `MFA_Bypasses/`, `OAuth/`, `SAML/`, `JWT/`, `Password_Reset_Functionality/`, `Weak_Password_Policy/`, `Host-Header/`. OWASP WSTG "Authentication Testing" (WSTG-ATHN) and "Identity Management" (WSTG-IDNT).

## A08 Software or Data Integrity Failures

Untrusted code or data treated as trusted.

Testable from outside: insecure deserialization (stack-dependent — check the language in your model), unsigned or unverified update and import mechanisms, missing subresource integrity on third-party scripts, CI/CD configuration exposure, webhook handlers that don't verify signatures, and client-side data the server accepts without re-validating.

Deserialization is high severity when it lands and needs care: proving it means demonstrating controlled behaviour, not achieving RCE and exploring. Stop at proof.

*Checklists*: HowToHunt `File_Upload/`, `CVES/`, `Web_Source_Review/`. PortSwigger Academy deserialization track.

## A09 Logging and Alerting Failures

**Largely not testable from black box, and out of scope on most programs.** You cannot see the vendor's logging from outside, and "you didn't alert on my testing" is not a report.

The narrow exceptions: log injection where user input reaches a log that's later rendered or parsed, and sensitive data appearing in logs you can actually reach (a debug endpoint, an exposed log file, an error page echoing a token).

Mark this "not testable from external black box" in your coverage record rather than pretending otherwise. Honest coverage beats padded coverage.

## A10 Mishandling of Exceptional Conditions

**New in 2025.** Applications that fail to prevent, detect, or respond to unusual situations — crashes, unexpected behaviour, and failing open.

**Read the scope boundary carefully before testing this one.** The category is adjacent to DoS, and DoS and volumetric testing are out of scope on essentially every bug bounty program. Do not test resource exhaustion, do not send high volume, do not try to crash anything.

What *is* legitimately testable: does the application **fail open** — when a dependency errors or a check throws, does the request get allowed rather than denied? Do error paths skip validation that the happy path enforces? Do exceptional inputs (malformed structures, unexpected types, boundary numeric values, unusual encodings) produce verbose errors that disclose internals, or produce different authorization outcomes than well-formed ones?

The valuable finding shape here is "the error path has weaker authorization than the normal path," which is a real bug and not a DoS. A single malformed request that reveals a stack trace is a finding; ten thousand requests that exhaust memory is a policy violation.

*Checklists*: HowToHunt `Status_Code_Bypass/`, `Misconfigurations/`. WSTG "Error Handling" (WSTG-ERRH).

---

## Coverage tracking

Record per category, per target, in `coverage.md`:

```markdown
| Category | Status | Notes |
|---|---|---|
| A01 Broken Access Control | tested | matrix run on 14 objects; 3 candidates |
| A02 Security Misconfiguration | tested | unauth pass; nothing on new assets |
| A03 Supply Chain | partial | bundle deps checked; build pipeline not reachable |
| A04 Cryptographic Failures | tested | reset token entropy sampled, looks random |
| A05 Injection | partial | no SSTI — static SPA, no server-side rendering |
| A06 Insecure Design | tested | 2 state machines walked; refund re-entry candidate |
| A07 Authentication Failures | tested | full ATO chain checked |
| A08 Integrity Failures | n/a | no deserialization surface, no upload |
| A09 Logging & Alerting | n/a | not testable from black box |
| A10 Exceptional Conditions | tested | error paths only; no DoS per program rules |
```

`n/a` with a reason is a complete entry. An empty cell is a gap.

## Checklist sources

**HowToHunt** (github.com/KathanP19/HowToHunt, GPL-3.0) — the mapping above uses its folder names. Practical, contributor-written methodology per vulnerability class, plus a `CheckList/` directory. Strongest on the classes bug bounty actually pays for. Quality varies by contributor and some entries are dated; treat it as leads rather than gospel.

**OWASP Web Security Testing Guide (WSTG)** — the most systematic option, with stable test IDs (WSTG-ATHZ-01 and so on) that make coverage tracking auditable. Use it when you want to be sure you didn't miss a category; use HowToHunt when you want the practical angle on a specific class.

**OWASP API Security Top 10** — separate list, worth walking on its own if the target is API-first. BOLA and BFLA map onto A01 here but the API list breaks them down more usefully.

**PortSwigger Web Security Academy** — best structured explanations and labs per class. Use it to learn a class you haven't worked before, then come back.

**PayloadsAllTheThings** and **HackTricks** — payload and technique references. Reach for these when you already know what you're testing and need a specific variant, not as a starting point.

Pin whichever you use to a commit or date in your notes. These repos change, and a coverage record that references a moving target isn't reproducible six months later.

## Payload and wordlist sources

**SecLists** (danielmiessler/SecLists) — the standard wordlist collection: discovery paths, parameter names, subdomains, usernames, passwords, fuzzing strings. Use `Discovery/Web-Content/` for content discovery and `Fuzzing/` for input testing.

Pick the smallest list that fits. `raft-small-words.txt` against a well-understood app beats `directory-list-2.3-big.txt` against everything — the big lists are how people generate load, trip WAFs, and get banned. Rate limits from the engagement config apply to wordlist-driven requests exactly as they do to everything else, and a wordlist run is the easiest way to blow through one without noticing.

**PayloadsAllTheThings** (swisskyrepo/PayloadsAllTheThings) — per-class payload references with bypass variants. Reach for it when you already know what you're testing and need a specific variant the obvious payload didn't reach, not as a starting point.

Two rules when pulling from either:

- **Read the payload before you send it.** These repos contain destructive examples alongside benign ones — SQLi entries that include `DROP`, RCE entries with reverse shells, file upload entries with webshells. Those violate the proof standard. Take the detection payload, not the exploitation payload.
- **Adapt the proof to `proof-standards.md`.** If a repo's PoC for a class is a shell, your version is `whoami`. If it dumps a table, yours is `SELECT version()`. The bypass technique is what you're borrowing; the payload's effect is yours to choose.

**Nuclei templates** (projectdiscovery/nuclei-templates) — useful as a targeted lead generator once `app-model.md` tells you the stack. Run the templates matching what's actually there rather than the full set. Everything nuclei produces is an unverified lead that goes through `bb-verify` like anything else.
