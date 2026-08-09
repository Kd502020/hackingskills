# Toolchain reference

Read once at the start of a run. `<eng>` is the engagement name; inside an
engagement directory every tool finds it from `scope.yaml` and the name can be
omitted from the `python3 lib/*.py` forms.

---

## `./bbq.sh` — every request

```bash
./bbq.sh <identity|anon> [our flags] [curl args] <url>
```

`identity` selects the cookie jar and the token. `anon` is always available and
is a genuine unauthenticated request, which is what makes an auth-bypass cell
meaningful.

| Flag | Effect |
|---|---|
| `--follow` (or `-L`) | Follow redirects, gating **each hop**. A hop that leaves scope stops the chain and says where. |
| `--full` | Print the whole body. Default caps at 4000 chars and keeps the rest on disk. |
| `--body-only` | Just the body — for piping into `jq`. |
| `--evidence NAME` | Also write request and response to `evidence/NAME/`. |
| `--no-renew` | Do not re-authenticate on a 401. Use when the 401 *is* the finding. |

Exit codes: `0` request made, `66` scope block, `67` session could not be
renewed. A scope block is not a retryable error.

Everything else is passed to curl, so `-X`, `-H`, `-d`, `--data-urlencode`,
`-F`, `--http1.1` all work as normal.

```bash
./bbq.sh user_b -X PATCH https://app.example.com/api/v1/orgs/7 \
  -H 'Content-Type: application/json' -d '{"role":"admin"}'

./bbq.sh anon --body-only https://app.example.com/api/v1/users/42 | jq .
```

**Redirects.** curl's own `-L` is disabled inside the wrapper on purpose. A 302
to a CDN or an identity provider is how testing traffic ends up at a host nobody
authorized; here each hop is gated, so that cannot happen silently.

---

## `bbhunt login` / `bbhunt session` — authentication

```bash
bbhunt session <eng>                  # table: password, 2FA seed, live session, recipe
bbhunt login <eng> --all              # replay every recipe
bbhunt login <eng> user_a             # one identity
bbhunt login <eng> --all --ensure     # verify first, log in only where needed
bbhunt login <eng> --all --verify     # who does the server think each session is
python3 lib/authn.py totp user_a      # current code, if you need it by hand
```

The recipe lives in `identities.yaml`, under the identity's `login:` key. The
full field list is in the header of `lib/authn.py`; the shape that covers most
apps:

```yaml
- id: user_a
  role: standard
  tenant: org_1
  login:
    email: "a+bb@you.dev"
    password_env: BB_PASS_USER_A
    totp_secret_file: .secrets/user_a.totp
    method: json                       # json | form | browser
    url: "https://app.example.com/api/login"
    fields: {email: "{email}", password: "{password}", totp_code: "{totp}"}
    token_path: "data.access_token"    # or token_from: "cookie:session"
    token_header: "Authorization: Bearer {token}"
    verify: "https://app.example.com/api/users/me"
    verify_expect: "a+bb@you.dev"
```

`verify_expect` is what makes `--ensure` cheap and makes a silent session
failure impossible: a 200 that doesn't contain your own email is not your
session.

Passwords come from the env var, or `.secrets/<id>.pass` if the env var is
unset. Secrets never go in `identities.yaml`, and the `Read` tool is denied on
that file and on `.secrets/` so they stay out of the transcript.

---

## `bbhunt browse` — a real browser

```bash
bbhunt browse <eng> routes /app /settings /billing   # record the SPA's API calls
bbhunt browse <eng> routes --base https://app.example.com /dashboard
bbhunt browse <eng> login user_a                     # UI login, export the session
bbhunt browse <eng> dialog 'https://host/s?q=<img src=x onerror=alert(1)>'
bbhunt browse <eng> shot https://host/page --out evidence/x.png
bbhunt browse <eng> open https://host/page           # visible, stays open
```

Global flags: `--identity <id>` (uses that identity's persistent profile),
`--headed`, `--settle <seconds>` for JS that loads slowly.

**`routes`** is the highest-value command in recon on a single-page app. The
bundle knows the real `/api/{service}/{version}/{resource}` paths with the real
parameter names; guessing them from the outside takes hours and gets them
subtly wrong. Output appends to `raw/browser-routes.jsonl` and prints one line
per distinct route with its status.

**`dialog`** is how a reflected string becomes a demonstrated execution. A
payload appearing in the response body proves reflection, not XSS — encoding
context, CSP, and sanitisation all decide the difference. This navigates with a
real DOM and reports whether a dialog actually opened.

The scope gate runs *inside* the browser via request interception, so a
third-party script cannot pull the session off-scope. Blocked requests are
counted and reported; the identifying header goes on every request; the rate
limit still applies. Profiles persist under `.browser/<identity>/`, which is
what makes a hard login a one-time cost.

---

## `bbhunt oob` — callbacks for blind classes

```bash
bbhunt oob <eng> start                        # listener up, prints the domain
bbhunt oob <eng> payload --tag c-14           # unique host for one candidate
bbhunt oob <eng> check  --tag c-14 --wait 30
bbhunt oob <eng> log
bbhunt oob <eng> stop
```

One tag per candidate. A single shared domain across forty tests produces a hit
nobody can attribute; a tagged one names the hypothesis that caused it.

```bash
HOST=$(bbhunt oob acme payload --tag c-14 --quiet)
./bbq.sh user_a "https://app.example.com/api/fetch?url=http://$HOST/"
bbhunt oob acme check --tag c-14 --wait 30
```

Two payload shapes, and the second matters more than people expect: `http://<host>/`
for a server-side fetch, and the bare `<host>` as a DNS-only lookup, which
survives egress filtering that blocks outbound HTTP. No callback is not proof of
absence — it is a reason to try a timing or error differential, and then to
record the candidate as unconfirmed rather than reporting it.

Never put a token, an internal hostname, or response content into the tag. The
listener is a public server; the tag leaves your machine.

---

## `bbhunt matrix` — access control, mechanically

```bash
bbhunt matrix <eng> probe \
  --owner user_a --as user_b,anon,user_c \
  --request "GET /api/v1/documents/7f3a" \
  --owner-data "Quarterly plan" --owner-data "a+bb@you.dev"

bbhunt matrix <eng> run --spec matrix.yaml
```

Two rules are enforced rather than remembered:

1. **The owner's baseline runs first.** If the owner cannot reach the resource,
   no other identity's response means anything, and the walk stops with an
   explanation instead of producing a false IDOR.
2. **A 200 is not access.** The verdict is whether `--owner-data` came back.
   A 200 with a filtered or empty body is access control working. If the strings
   you named aren't even in the owner's own response, the assertion could never
   fire and the tool tells you so.

The relationship between identities decides the class: `anon` → auth bypass,
same role and tenant → horizontal, different tenant → tenant isolation, lower
role → vertical. Higher-privilege access is flagged as possibly legitimate,
because it often is — check the app's own rules in `app-model.md`.

Spec file for a full table:

```yaml
base: https://app.example.com
identities: [user_a, user_b, anon, user_c, admin_a]
resources:
  - name: document
    owner: user_a
    request: "GET /api/v1/documents/7f3a"
    owner_data: ["Quarterly plan"]
  - name: document-delete
    owner: user_a
    request: "DELETE /api/v1/documents/7f3a"
    expect_owner: 204
    destructive: true        # valid only because both identities are yours
```

Anomalous cells append to `candidates.jsonl` with `verified: false`. Nothing
here is a finding; `bb-verify` rebuilds each one from scratch and tries to kill
it.

---

## `bbhunt watch` — continuous coverage

```bash
bbhunt watch <eng>                    # one pass, print the delta, exit
bbhunt watch <eng> --interval 360     # every six hours
0 */6 * * * cd /path/to/bbhunt && ./bin/bbhunt watch acme >> logs/watch.log 2>&1
```

Only the delta matters. A notification that fires every six hours with the same
400 hosts gets muted inside a week, and then it is worse than nothing.

---

## `bbhunt js` / `bbhunt api` — surface the crawler cannot reach

```bash
bbhunt js  <eng> [--limit 120] [--identity anon]
bbhunt api <eng> [--limit 25]  [--identity user_a]
```

`js` fetches the `.js` URLs already in `raw/` (recon collects them; `bbhunt
browse <eng> routes /` makes a SPA load the lazily-imported ones first), parses
each for endpoint strings and credential-shaped values, and writes:

| File | Contents |
|---|---|
| `raw/js-endpoints.txt` | every path-like string found |
| `raw/js-api-paths.txt` | the subset matching `/api/`, `/v1/`, `/graphql`, `/admin`, `/internal`… — read this one first |
| `.secrets/js-secrets.jsonl` | full matches, `chmod 600`, and `Read` is denied on the directory |

Only a fingerprint is printed (`AKIA…(20b, sha256:…)`). The transcript does not
become a second copy of the target's leak, and you can still tell two hits
apart. Most keys in a bundle are public by design — `asset-discovery.md` §3 has
the triage.

`api` probes ~40 description and debug paths per host and sends a GraphQL
introspection query to the usual four endpoints. A schema found here is the
single most valuable artifact in an engagement: it is `app-model.md`'s content,
written by the developers. Run it before planning any API testing.

---

## `bbhunt params` / `bbhunt content` — inputs and paths nothing links to

```bash
bbhunt params  <eng> --url 'https://app/api/v1/orders' [--identity user_a]
bbhunt content <eng> --url 'https://app/' [--ext json,bak] [--wordlist F] [--limit 1500]
```

`params` sends batches of 20 candidate names carrying a canary and bisects only
the batches that move the response, so ~200 names costs ~20 requests rather than
200. A hit means the handler *read* the parameter — reflected, or the response
changed. Undocumented parameters are where debug flags, role overrides and
internal filters live; this is the higher-value of the two and by a wide margin.

`content` calibrates first: it requests a path that cannot exist and records the
answer, then reports only what differs. Without that step a SPA answering 200
with the same shell for every unknown path yields a wordlist's worth of false
positives.

Both share the engagement rate limit, so they are slow on purpose — at 5/s a
1500-word list is about five minutes, and the tool prints the estimate before
starting. Both are Tier 2: a wordlist pointed at the target is a scanner
running, whoever pointed it.

---

## `bbhunt takeover` — dangling DNS

```bash
bbhunt takeover <eng>                 # CNAMEs pointing at takeover-prone services
bbhunt takeover <eng> --check-http    # …and fetch each to look for the unclaimed page
```

Reads `raw/cnames.txt` from recon against ~35 service fingerprints. A CNAME
alone is not a finding — the finding is the CNAME *plus* that provider's "this
resource is unclaimed" response, which is what `--check-http` establishes.

**It does not claim the resource, and neither should you.** Registering the
bucket or the app name means controlling a hostname belonging to someone else,
on infrastructure nobody authorized you to use. The dangle is the proof. If a
program explicitly asks for a claim as confirmation, that is Tier 3 — ask, and
get the answer in writing.

---

## `bbhunt race` — is that limit atomic

```bash
bbhunt race <eng> user_a --url 'https://app/api/coupon/redeem' \
    -X POST -d '{"code":"WELCOME10"}' --count 20 --baseline
bbhunt race <eng> user_a --url 'https://app/api/token' --expect-unique
```

| Flag | Effect |
|---|---|
| `--count N` | connections, default 20, refused above 50 |
| `--baseline` | one request alone first, so you know what a normal response looks like |
| `--expect-unique` | invert the verdict: identical responses are the bug |
| `-X` `-H` `-d` | as curl |

Last-byte synchronisation: every connection is opened and written up to its
final byte, all of them wait on a barrier, then the last bytes go together — so
the target's parsers finish at the same instant however uneven the network path
was. A loop around `./bbq.sh` cannot do this; requests a fifth of a second apart
are serialised by arrival and every limit holds.

Verdicts: `RACE` (more than one succeeded), `HOLDS` (exactly one), `COLLISION`
(with `--expect-unique`), `INCONCLUSIVE` (none succeeded — check the endpoint
with a single request first). Results append to `raw/race.jsonl`; a `RACE` or
`COLLISION` also writes a candidate.

The burst takes one slot from the shared rate limit and is traced as a burst
with its size. It is Tier 2 by construction — it creates whatever got
double-redeemed, and it looks in the target's logs exactly like what it is.
Point it at your own accounts' resources, and re-run before reporting: one
burst is not reproducibility.

---

## `bbhunt auto` — the unattended loop

```bash
bbhunt auto <eng>                                  # until stopped
bbhunt auto <eng> --cycles 12 --interval 90 --max-turns 150
bbhunt auto <eng> --dry-run                        # print cycle 1's brief and stop
touch engagements/<eng>/STOP                       # end after the current cycle
```

Each cycle: re-run recon (every `--recon-every` cycles, default 4), read the
files, choose the phase, start a **fresh** agent process with that phase as its
focus, log the result to `state/cycles.jsonl`.

| Files say | Phase |
|---|---|
| no `app-model.md` | understand |
| ≥3 unverified candidates | verify |
| new hosts or endpoints in `delta/` | new-surface |
| OWASP rows missing from `coverage.md` | coverage |
| everything else | depth — logic, chains, races |

Verification outranks new discovery deliberately. Authorization and the testing
window are re-checked at the top of every cycle, not once at the start, so a
pentest window closing overnight stops the morning cycle with nobody present.

It stops on: `ESCALATION.md` (the agent's Tier 3 stop button — it also blocks
every future cycle), a `STOP` file, a failed authorization recheck, `--cycles`,
or `--until`.

---

## What is enforced where

Worth knowing precisely, because it tells you what is not negotiable.

| Gate | Enforced in |
|---|---|
| `authorized_by` non-empty; pentest window open; contact present | `lib/engagement.py`, `lib/scope_filter.py` — both refuse to load |
| Default-deny scope match, out-of-scope beats in-scope, IDN and userinfo normalisation | `lib/scope_filter.py` |
| Scope gate on every tool request, and on every hop of a redirect | `lib/net.py` `Guard.gate` |
| Scope gate on every request a shell command would make | `lib/hook_scope.py`, a `PreToolUse` hook — denies the command |
| Scope gate inside the browser | `lib/browser.py` CDP request interception |
| Rate limit, shared across all tools | `lib/net.py` `Guard.throttle`, one lock file per engagement |
| Two same-privilege identities before authenticated mode | `lib/engagement.py` |
| Destructive shell, brute-force and load-generation tools, CAPTCHA services | `deny` list in `.claude-settings.json` |
| Flags no engagement authorizes (`sqlmap --os-shell`, `nmap -sS`, unrated `ffuf`, `curl \| bash`) | `lib/hook_scope.py` `DANGEROUS` — permission patterns are prefix matches and cannot express "this tool, not that flag" |
| Race concurrency ceiling | `lib/race.py` — refuses above 50 rather than clamping |
| Secrets out of the transcript | `Read` denied on `identities.yaml` and `.secrets/`; `bbhunt js` writes matches there and prints only a fingerprint |

A scope block, a closed window, or a hook denial is a decision made in code.
There is no flag for it and looking for one is the signal to stop rather than
the obstacle to route around.
