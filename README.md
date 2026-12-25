# bbhunt

An engagement harness for agent-driven security testing — bug bounty and contracted pentest.

> **Authorized testing only.** This drives real traffic at real systems. Use it against targets you have written permission to test: a bug bounty program that names the asset in scope, or a signed statement of work. `authorized_by` is a required field with no bypass flag, the scope filter is default-deny, and a pentest refuses to run outside its window — those are load-bearing, not decoration. Testing a system you are not authorized to test is a crime in most jurisdictions regardless of intent or outcome, and no part of this repository will help you do it. MIT licensed; the licence disclaims warranty and liability, and that includes how you use it.

The split is deliberate. **Deterministic things live in code**: authorization gates, scope filtering, rate limits, the recon pipeline, the testing window. **Judgment lives in the agent**, driven by seven skills. An agent can be argued out of a rule in a prompt; it cannot be argued out of a function that refuses to return.

This is manual-depth hunting executed by an AI, not automated scanning. Requests come from hypotheses, not from a template list. Proofs are harmless by construction.

## Quickstart

```bash
git clone https://github.com/ibrahimatix0x01/hackingskills.git bbhunt
cd bbhunt && ./install.sh
```

Then open `templates/PROMPT.md`, fill in six lines, and paste it into an agent running in this directory:

```
TARGET      app.acme.com
PROGRAM     https://hackerone.com/acme

ACCOUNT 1   a+test@you.dev : hunter2
ACCOUNT 2   b+test@you.dev : hunter2
```

That is the whole input. The agent reads the program's policy page to derive scope and the rate limit, creates the engagement, works out how login actually works, then runs recon → model → unauthenticated → authenticated → verify → draft report. It stops for exactly two things during setup: it can't retrieve the policy page or that page doesn't name your target as in scope, and it can't establish a login. Everything else it decides.

Prefer to drive it yourself? Skip to [Use](#use). Want it to keep going for a week? [The loop](#the-loop).

## Install

```bash
git clone https://github.com/ibrahimatix0x01/hackingskills.git bbhunt
cd bbhunt && ./install.sh
```

Installs the ProjectDiscovery toolchain, python deps, SecLists, PayloadsAllTheThings, HowToHunt, nuclei templates, and puts `bbhunt` on your PATH. Needs Go 1.21+ and Python 3.10+.

## Use

### Bug bounty

```bash
bbhunt init acme --url https://app.acme.com \
    --authorized-by "https://hackerone.com/acme" --handle yourname
```

### Client pentest

```bash
bbhunt init acme --type pentest --url https://app.acme.com \
    --authorized-by "SoW-2026-0418, signed 2026-07-30 by J. Okonkwo (CTO)" \
    --window 2026-08-01:2026-08-22 \
    --contact "soc@acme.example, +234-xxx" \
    --handle yourname
```

The window and contact aren't paperwork. `bbhunt` refuses to run before the window opens or after it closes — an expired SoW is expired authorization, and the fix is a written extension, not momentum.

### Credentials

```bash
bbhunt creds acme --add user_a --role standard --email a+t@you.dev
bbhunt creds acme --add user_b --role standard --email b+t@you.dev
export BB_PASS_USER_A='...' BB_PASS_USER_B='...'
```

Two accounts minimum for authenticated mode, and `bbhunt` enforces it. With one account, broken access control is unprovable, and the only way to test it is against records belonging to real users. Two accounts you control means you exercise the bug against yourself.

Passwords live in environment variables. `identities.yaml` is chmod 600 and gitignored.

### Run

```bash
bbhunt check acme                # preconditions, credentials, tooling
bbhunt recon acme                # scope-filtered discovery pipeline
bbhunt run acme                  # launch the agent
bbhunt run acme --unattended     # nobody is watching the terminal
```

`run` writes `kickoff.md` and hands off to Claude Code with the skills and engagement directory mounted. Without the `claude` CLI it prints the kickoff so you can paste it into whatever agent you use.

`--unattended` starts it with `.claude-settings.json` from the engagement directory: the capability commands below are pre-approved, destructive shell and brute-force tooling are denied outright, secrets are unreadable by the `Read` tool, and a `PreToolUse` hook re-checks every shell command against the scope filter. `--yolo` skips permission prompts entirely; the gates that live in code still hold, and nothing else does.

What the unattended agent can reach without asking: the whole installed toolchain (~40 tools — ProjectDiscovery, `ffuf`, `arjun`, `dalfox`, `sqlmap`, `jsluice`, `trufflehog`, `nmap`, `semgrep`), the wordlist and payload trees under `~/.bbhunt` (SecLists, PayloadsAllTheThings, HowToHunt), package managers to install what is missing, and the passive OSINT sources — crt.sh, the Wayback Machine, Common Crawl, URLScan, certificate transparency.

Widening that changes what the agent can *do*, not where it can point. Every one of those tools still passes through the same scope gate on the way out, because the gate is at the harness level rather than inside each tool. The permitted OSINT sources are read-only archives *about* the target, which the skills already treat as unrestricted research — reading crt.sh is `WebFetch` with a different syntax, and denying it cost the passive half of recon for no safety gain.

Three things are denied that a permission allowlist cannot express, so they live in the hook instead: `sqlmap --os-shell` and friends (command execution and bulk extraction, past proof), `nmap -sS` and the `vuln`/`brute`/`dos` NSE categories (root, exploitation, volumetric), content discovery with no rate flag (one shared rate budget, and a wordlist is the fastest way to spend it), and piping a download into a shell.

## Autonomy

A run that stops every twenty minutes for a login, a permission prompt, or a code off a phone produces nothing. These are the commands the agent drives itself, and they share one scope gate, one rate limit, one identifying header and one trace:

```bash
./bbq.sh user_b -X GET https://app.acme.com/api/v1/documents/7f3a   # any request
bbhunt login acme --all                    # sessions; TOTP generated locally
bbhunt session acme                        # what am I resuming from
bbhunt browse acme routes /app /settings   # real browser: the SPA's own API routes
bbhunt browse acme dialog '<url>'          # did the payload execute, or just reflect
bbhunt oob acme start                      # callbacks, so blind classes are provable
bbhunt matrix acme probe --owner user_a --as user_b,anon \
    --request "GET /api/v1/documents/7f3a" --owner-data "Quarterly plan"

bbhunt api acme                            # swagger / openapi / graphql / actuator
bbhunt js acme                             # bundles: endpoints, and secrets
bbhunt params acme --url '<endpoint>'      # parameters nobody documented
bbhunt content acme --url '<host>/'        # paths nothing links to, 404-calibrated
bbhunt takeover acme --check-http          # dangling CNAMEs
bbhunt race acme user_a --url '<url>' -X POST -d '{}' --baseline

bbhunt watch acme --interval 360           # continuous re-recon, cron-friendly
bbhunt auto acme --cycles 12 --interval 90 # the whole loop, unattended
```

Several of these change what the agent can reach at all. **The browser** makes single-page apps testable — the bundle knows the real API routes and their parameter names, and it is the only way to tell a reflected string from executed JavaScript. **The callback channel** turns "possible SSRF" into a timestamped hit from the target's own egress. **The matrix** runs the access-control walk with the owner baseline and the owner-data assertion enforced, which are the two mistakes that otherwise produce a report that dies in triage. **`api`** finds the schema when one is exposed, and a schema is `app-model.md` written by the developers. **`race`** reaches a class nothing else here can: it opens N connections, writes all but the last byte of each, and releases those bytes together, so the requests land inside the sub-millisecond window between a check and the write that follows it — a loop around `./bbq.sh` is serialised by arrival and every limit holds.

The discovery commands go through the same gated request path as `./bbq.sh`, which makes them slower than the standalone equivalent and puts their traffic in the trace. `ffuf`, `arjun`, `dalfox`, `nuclei` and the rest are installed and pre-approved for when you want the speed instead — they are a second request path, so they do not share the rate limit.

`bbhunt js` writes secrets it finds to `.secrets/` (which the `Read` tool is denied) and prints only a fingerprint, so the transcript does not become a second copy of the target's leak.

## The loop

`bbhunt run` is one session with a human somewhere nearby. `bbhunt auto` is the thing that runs for a week:

```bash
bbhunt auto acme --cycles 12 --interval 90 --max-turns 150
bbhunt auto acme --dry-run          # print the first cycle's brief, run nothing
touch engagements/acme/STOP         # end after the current cycle
```

Each cycle re-runs recon on a schedule, reads the engagement's files, decides what that cycle is for, and starts a **fresh agent process** pointed at it:

| Files say | Cycle is for |
|---|---|
| no `app-model.md` | building it — nothing downstream works without it |
| ≥3 unverified candidates | closing them |
| new hosts or endpoints in `delta/` | the new surface |
| OWASP rows missing from `coverage.md` | the gaps |
| everything else | depth: logic, chains, races |

The supervisor holds no opinion about the target — it reads files and picks a phase. That is the point. A single long-lived agent builds a theory of the target and then reasons from it forever, so a wrong inference in hour two contaminates everything after it; `bb-session` prescribes short-lived workers over durable files, and this makes that structural. A wrong inference in cycle 3 dies with cycle 3.

Verification outranks new discovery deliberately: a growing backlog of unverified candidates is the failure mode of every autonomous scanner ever built.

Authorization and the pentest window are re-checked at the top of **every** cycle, not once at the start, so a window that closes overnight stops the morning cycle with nobody present. The loop also stops on a `STOP` file, on `--cycles`/`--until`, and on `ESCALATION.md` — the agent's Tier 3 stop button, which halts the current run and every cycle scheduled after it.

Logins are declarative: write the flow into `identities.yaml` once and `bbhunt login` replays it, including a second factor generated locally from your own account's seed. A 401 mid-run is not a blocker — `./bbq.sh` re-authenticates and retries once by itself. For a flow curl cannot replay at all, `method: browser` opens a visible window, you clear whatever is in the way once, and the captured session carries the rest of the run.

**No anti-automation control is defeated anywhere in this.** A CAPTCHA on your own login is cleared by you, by hand, once — the persistent profile means it is usually never asked again. There are no solver services, and the ones that exist are in the deny list. A CAPTCHA blocking something you are *testing* is a control under test, and a bypass you find there is a finding to report, not a tool to build.

## The skills

Seven skills. Two set the rules for the run, four are the phases of work, and one turns a verified finding into a submission. Each is a `SKILL.md` plus reference files that are read on demand rather than loaded up front — the SKILL is the method, the references are the depth.

```
bb-session     run discipline — budgets, reflection, escalation tiers
bb-operate     capability — the toolchain, and what to decide without asking
     ↓
bb-recon       the pipeline: archives, certs, JS, dangling DNS, ports, diffed
     ↓
bb-understand  app-model.md — roles, objects, state machines, business rules
     ↓
bb-test        OWASP Top 10:2025, weighted toward business logic
     ↓
bb-verify      independent validation, then a human presses send
     ↓
bb-report      platform formatting and the downgrade negotiation
```

### bb-session — how to run for hours without going wrong

Read first. It decides **when to stop**.

The central rule is counter-intuitive: *do not run a whole engagement in one accumulating context*. An agent that has worked a target for two hours has built a theory of it, and if an early inference was wrong, everything after is built on the error. Humans discard bad theories; agents keep reasoning from them. So the coordinator holds durable state in files, each hypothesis gets a fresh working context, and when it resolves — proved, disproved, or out of budget — the outcome is written to disk and the context is thrown away. The test: *if the session died now, could a fresh agent continue from the files alone?*

Also covers turn and spend budgets, a reflection checkpoint at 60% of budget, loop detection (three near-identical attempts forces a strategy change, not a nudge), the full-trace requirement, and the escalation tiers below.

**Escalation tiers.** Tier 1 proceeds silently and is far wider than agents assume — anything in scope, non-destructive and reversible. Tier 2 proceeds but is recorded prominently: anything that creates an artifact or points a scanner at the target. Tier 3 stops and asks, and there are exactly five: proof would need data outside the test accounts; the path leaves scope; the window closed or authorization is ambiguous; a response returned real user data you didn't expect; or there's evidence the target is **already compromised by someone else**. That last one overrides everything.

### bb-operate — what you can reach for without asking

Read second. It decides **what you settle yourself**. Its pair is `bb-session`, and they fail in opposite directions: without the first a run goes further than it was authorized to, without the second it stops every twenty minutes for permission it already has.

Covers the whole capability surface — the request helper, declarative logins with locally generated second factors, the browser, the callback channel, the matrix, the discovery commands, the race harness, and the unattended loop. Plus the diagnostic table for when something breaks mid-run: what to do about a WAF answering 403, a 429, a missing tool, a dead browser, a silent OOB channel, a matrix with no baseline.

It also draws the line on anti-automation controls: clear a CAPTCHA on *your own* login once, by hand; never build a bypass. A CAPTCHA blocking something you're *testing* is a control under test, and a bypass you find there is a finding to report, not a tool to build.

| Reference | What's in it |
|---|---|
| `references/tooling.md` | Per-command flag reference for every capability command, what each writes to disk, and a table of exactly which gate is enforced in which file |
| `references/bypass-techniques.md` | The fuller 403/WAF bypass ladder once the three-attempt cap in the SKILL's own diagnostic table isn't enough — vendor fingerprinting, header/path/method/encoding tricks, sqlmap tamper scripts for WAF'd SQLi |

### bb-recon — discovery, scope-filtered

Runs the fourteen-stage pipeline and interprets it. The filter runs *before* any stage that sends packets, and out-of-scope beats in-scope always.

| Reference | What's in it |
|---|---|
| `references/asset-discovery.md` | What each stage is *for* and which output to read first, ranked by yield: the delta, then archives, JS, certificates, dangling DNS, content discovery, and bruteforce last |
| `references/projectdiscovery-tools.md` | Per-tool flags and install notes, for when a tool behaves unexpectedly |
| `references/scope-rules.md` | Scope edge cases, wildcard traps, third-party assets. Read before writing a scope file |
| `references/precedent-research.md` | Finding disclosed findings fast, before sinking hours into a hypothesis — tiered research order, fast-research-tool usage, key-verification guidance |

The ranking matters more than the tooling. Most people run content discovery and bruteforce and skip archives and JavaScript; invert that.

### bb-understand — build the model before testing

Produces `app-model.md`: every role and what each is *supposed* to reach, object types and their identifiers, the state machines, the tenancy model, every business rule with money or access attached, and every distinct way to become authenticated.

**Not optional.** `bb-test` depends on it, because without a documented permission model you cannot tell a broken boundary from an intended one — and the highest-value category, business logic, is only reachable from the state machines.

| Reference | What's in it |
|---|---|
| `references/app-model-template.md` | The structure to fill in, section by section, each mapping to a class of bug |

### bb-test — the testing itself

OWASP Top 10:2025 across two modes, weighted toward business logic. Produces `candidates.jsonl` — observations, never findings.

| Reference | What's in it |
|---|---|
| `references/logic-bugs.md` | The deepest file here and the best yield. State machine violations, quantity/price/currency, races, quota abuse, identity relationships, time logic, cross-feature interaction, failure paths — and how to prove each without causing damage |
| `references/api-testing.md` | BOLA, BFLA, mass assignment and over-exposure, auth at the API edge, resource consumption without crossing into DoS, versions and environments, and GraphQL |
| `references/auth-flows.md` | Registration and account linking, password reset, session lifecycle, JWT, OAuth/OIDC, SAML, MFA, and credential-binding/account-linking abuse (adding a new login method to an account that already has one, and the chain that turns a stolen token into permanent ATO) — every distinct door into the app, tested against your own accounts |
| `references/otp-mfa-bypass.md` | Mechanical OTP/2FA verification-endpoint checklist — response/status-code tampering, type confusion, OTP leakage, identifier mismatch, cross-account and cross-flow code reuse, race conditions, header-based side doors. Companion to `auth-flows.md` §7 |
| `references/client-side.md` | Reflected/stored/DOM XSS — including the non-special-URL-scheme redirect-sanitizer bypass and keyword-filter payload construction — postMessage, prototype pollution, client-side path traversal, CSRF, CORS, cache poisoning and deception, and when clickjacking counts |
| `references/injection.md` | SQLi, NoSQLi, command injection, SSTI, XXE, SSRF — differential and blind detection methods, minimum-proof per class |
| `references/deserialization.md` | Wire-signature fingerprinting per language, gadget-chain tooling (ysoserial, PHPGGC), the ASP.NET ViewState/padding-oracle chain |
| `references/llm-ai-attacks.md` | MCP tool-description poisoning, indirect/RAG injection with canary-token detection, system-prompt extraction, model/API-key harvesting |
| `references/framework-quickwins.md` | Per-framework 1-request RCE chains (Spring Actuator, Log4Shell, Fastjson, ThinkPHP, Flask debug PIN, Tomcat Manager, Struts2, OFBiz, Confluence), version-gated |
| `references/dependency-confusion.md` | The only acceptable PoC method — callback-only beacon, ARIN verification, immediate unpublish after confirmation |
| `references/bac-matrix.md` | How to construct the access-control matrix and what each cell should return |
| `references/owasp-coverage.md` | All ten categories mapped to what's actually testable black-box, with pointers into HowToHunt, WSTG, SecLists and PayloadsAllTheThings |
| `references/proof-standards.md` | Per-class table of the smallest harmless action that proves each bug. Read before your first session |

Two rules run through all of it. **Only your own accounts** — every identity is one you control. **Stop at proof** — one record demonstrates a bug; enumerating a thousand is data exfiltration and turns a valid report into an incident.

### bb-verify — before anything is reported

Rebuilds each candidate independently and tries to disprove it. A candidate that cannot be reproduced is a false positive — recorded as such, which is a result and not a failure. Survivors go to `report/FINDINGS.md`.

| Reference | What's in it |
|---|---|
| `references/report-template.md` | The report structure, and what triagers actually care about in order: reproduction steps that work, evidence of the consequence, honest impact |

**Nothing auto-submits.** The output is a draft plus a checklist; a human reads one line and decides.

### bb-report — formatting, and the negotiation afterward

Everything here assumes a finding already cleared `bb-verify`'s human gate. This skill doesn't re-score anything — it formats the already-confirmed draft for the specific platform (HackerOne, Bugcrowd, Intigriti each read slightly differently), and it's what to reach for when a triager pushes back and the question is whether to concede or respond.

| Reference | What's in it |
|---|---|
| `references/templates-h1.md`, `templates-bugcrowd.md`, `templates-intigriti.md` | Per-platform structure and conventions — VRT category, "Expected vs Actual," video over screenshots, whichever a given platform expects |
| `references/cvss-reference.md` | Full 3.1 metric table, and exactly what changed in 4.0 |
| `references/downgrade-counters.md` | Scripted response for each of the six standard triager objections — and the one rule that matters more than any script: concede when the pushback is correct |

### Using the skills without bbhunt

The `skills/` directory is self-contained methodology — plain markdown, no dependency on the harness. Point any agent at it:

```bash
claude --add-dir /path/to/bbhunt/skills
```

You lose the enforcement (the scope gate, the shared rate limit, the two-identity requirement, the trace) and keep the method. That trade is worth understanding before you make it: the skills tell an agent what good work looks like, and an agent can be argued out of a rule in a prompt. It cannot be argued out of a function that refuses to return.

## What's enforced in code

| Gate | Where |
|---|---|
| `authorized_by` non-empty, `in_scope` non-empty | `lib/engagement.py` |
| Pentest window open; emergency contact present | `lib/engagement.py` |
| Default-deny scope matching, out-of-scope beats in-scope | `lib/scope_filter.py` |
| Hostname normalization (userinfo, IDN, ports, trailing dots) | `lib/scope_filter.py` |
| Bare IPs denied unless explicitly allowed | `lib/scope_filter.py` |
| Two same-privilege identities before authenticated mode | `lib/engagement.py` |
| Rate limit and identifying header on every stage | `lib/recon.sh`, `lib/net.py` |
| Scope filter runs before anything touches the network | `lib/recon.sh`, `lib/net.py` |
| Scope gate on every tool request, and on every redirect hop | `lib/net.py` |
| Scope gate on every shell command, whatever tool it reaches for | `lib/hook_scope.py` (a `PreToolUse` hook — denies) |
| Scope gate inside the browser, per request | `lib/browser.py` (CDP interception) |
| One rate limit shared by every tool, not one per tool | `lib/net.py` (single lock file) |
| Owner baseline before an access-control cell counts | `lib/matrix.py` |
| A 200 is not access — assert on the owner's data | `lib/matrix.py` |
| Lost OOB callbacks reported as broken, never as quiet | `lib/oob.py` |
| Destructive shell, brute-force and load tools, CAPTCHA services | `deny` in `.claude-settings.json` |
| Flags no engagement authorizes (`sqlmap --os-shell`, `nmap -sS`, unrated `ffuf`, `curl \| bash`) | `lib/hook_scope.py` — permission patterns are prefix matches and cannot express "this tool, not that flag" |
| Race concurrency ceiling of 50, refused rather than clamped | `lib/race.py` |
| Discovered secrets never printed, only fingerprinted | `lib/discover.py` → `.secrets/`, which `Read` denies |
| Authorization and window re-checked before every unattended cycle | `lib/auto.py` |
| Secrets out of the transcript | `Read` denied on `identities.yaml`, `.secrets/` |

The filter rejects `notexample.com`, `example.com.evil.com`, `evil.com@example.com`, and punycode lookalikes. Test yours before trusting it:

```bash
python3 lib/scope_filter.py --scope engagements/acme/scope.yaml --check some.host.com
```

## What's enforced by the skills

**Proof standard** — smallest harmless action that demonstrates control. `alert(1)`, `whoami`, `mkdir /tmp/poc-<marker>`, a DNS callback. Never a shell, never persistence, never exfiltration. Per-class table in `skills/bb-test/references/proof-standards.md`.

**Destruction boundary** — you may destroy data belonging to your own test accounts, and nothing else. Proving "B can delete A's document" where both are your accounts is a clean proof; against a real customer's object you show the endpoint accepts the request and stop.

**Absolute stops** — no DoS or volumetric testing, no lateral movement past proof, no use of discovered credentials, no persistence, no third-party systems, no real user data.

**Escalation** — Tier 3 means stop and ask: proof would need data outside the test accounts, the path leaves scope, the window closed, a response returned real user data you didn't expect, or there's evidence the target is already compromised by someone else. That last one overrides everything.

**Nothing auto-submits.** The output is a draft plus a checklist. The validator rebuilds the PoC in a clean container and confirms it; you read one line and decide.

## Layout

```
bbhunt/
├── install.sh
├── bin/bbhunt
├── .claude/settings.json   permissions + scope hook for working on bbhunt itself
├── lib/
│   ├── engagement.py       config model, precondition gates
│   ├── scope_filter.py     deterministic scope matching
│   ├── net.py              Guard: the gate, the shared rate limit, the trace
│   ├── req.py / bbq.sh     every request; gated redirects, token injection, re-auth
│   ├── authn.py            declarative logins, local TOTP, session verification
│   ├── browser.py          CDP driver: SPA routes, DOM proof, hard logins
│   ├── oob.py              interactsh channel, per-candidate tags, health check
│   ├── matrix.py           the access-control matrix, baseline enforced
│   ├── discover.py         JS/secrets, content, params, takeover, API surface
│   ├── race.py             last-byte-synchronised burst, with a verdict
│   ├── auto.py             the unattended loop: phase selection and cycle budget
│   ├── kickoff.py          the agent's brief, shared by run and auto
│   ├── hook_scope.py       PreToolUse hook: scope gate + dangerous-flag denies
│   └── recon.sh            the pipeline
├── templates/              scope, identities, and engagement permission scaffolds
├── skills/
│   ├── bb-session/         run discipline
│   ├── bb-operate/         + tooling, bypass-techniques — capability and autonomy doctrine
│   ├── bb-recon/           + projectdiscovery-tools, scope-rules, asset-discovery,
│   │                         precedent-research
│   ├── bb-understand/      + app-model-template
│   ├── bb-test/            + logic-bugs, api-testing, auth-flows, otp-mfa-bypass,
│   │                         client-side, bac-matrix, owasp-coverage, proof-standards,
│   │                         injection, deserialization, llm-ai-attacks,
│   │                         framework-quickwins, dependency-confusion
│   ├── bb-verify/          + report-template
│   └── bb-report/          + templates-h1, templates-bugcrowd, templates-intigriti,
│                             cvss-reference, downgrade-counters
└── engagements/<name>/     per-target state (gitignored)
```

## Recon stages

`bbhunt recon` runs fourteen stages. Each checks for its tool and says what was lost when it is absent, rather than failing the run or — worse — succeeding quietly with less coverage. `bbhunt check` lists what is missing before you start.

Passive enumeration · scope filter · permutations and DNS bruteforce · resolve · certificate SAN mining · CDN classification and port discovery · probe · historical URLs · crawl · JavaScript · parameters · template scan · dangling DNS · diff.

Two are off by default because they are loud:

```bash
BRUTE=1 bbhunt recon acme     # DNS bruteforce and permutations
PORTS=1 bbhunt recon acme     # port discovery beyond 80/443
SKIP="certs js" bbhunt recon acme
```

Certificate SAN mining feeds what it finds **back through the scope filter** and re-resolves whatever is new, so it widens discovery without widening authorization. The archive stage (`gau`, `waybackurls`) sends no packets to the target at all and is consistently the largest source of endpoints — read `raw/historical-urls.txt` before anything else, and mine it for parameter names.

Per engagement: `scope.yaml`, `identities.yaml`, `bbq.sh`, `.claude-settings.json`, `app-model.md`, `coverage.md`, `candidates.jsonl`, `surface.json`, `raw/`, `delta/`, `evidence/`, `findings/`, `runs/`, and gitignored session state in `.jars/`, `.secrets/`, `.browser/`.

## Notes

**Subfinder API keys** go in `~/.config/subfinder/provider-config.yaml`. Without them you're running about a third of the passive sources — free tiers at VirusTotal, SecurityTrails, Shodan, Censys, and GitHub cover most of the value.

**"No automated scanning" clauses.** Agentic testing and scanning produce very different traffic, but some rules of engagement predate agents and don't define the term. Where it's ambiguous, ask the program and record the answer in `scope.yaml` under `agent_testing_confirmed`. Note that when the agent reaches for nuclei or a wordlist, that *is* a scanner running under the clause regardless of who pointed it.

**Never commit `identities.yaml`, `.secrets/`, `.jars/`, `raw/`, or `evidence/`.** The per-engagement `.gitignore` handles it; check before you push anyway.

**OOB needs a current interactsh-client.** An outdated one registers with the server, receives the callbacks, and cannot decrypt them — which looks exactly like the target never calling back. `bbhunt oob check` detects this and reports the channel as broken rather than quiet, because a silent false negative on blind classes is worse than no channel at all. Current interactsh needs Go 1.24+.

**Research and test traffic are different.** The scope filter governs where you send test traffic; it does not govern reading. The product's docs, changelog, API reference, the company's GitHub, disclosed reports, CVE writeups — all of that is `WebFetch` and `WebSearch`, unrestricted, and the changelog and API reference are the two highest-value documents in an engagement.

## Only test what you're authorized to test

`authorized_by` is not a formality — it's the field that separates this from a crime. There is no flag to skip it, and if you find yourself wanting one, that's the signal to stop rather than the obstacle to route around.
