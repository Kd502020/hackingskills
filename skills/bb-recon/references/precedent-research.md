# Precedent research — finding real disclosed findings fast

Before sinking hours into a hypothesis, check whether it's already been found — on this exact target, on this exact tech stack, or on a structurally similar app. This is cheap compared to the alternative (re-discovering a known duplicate the hard way), and it's also the fastest way to learn how a vuln class actually gets exploited on real targets rather than in a theoretical writeup.

## Tier 1 — fast research (preview.is or equivalent)

Start here for any "has someone already found X on Y" question. A fast-research tool aggregates and summarizes across disclosed reports, writeups, and public databases in one query rather than cross-referencing five sites by hand.

Workflow:

1. Query with the specific combination: target name (or tech stack, if the target itself has no public history) + vuln class + any distinguishing detail — "IDOR in Stripe-integrated checkout flow", not just "IDOR".
2. Read the top few results for the actual request/response shape used, not just the headline — the headline tells you the class, the body tells you the technique.
3. If a near-identical report already exists against *this* program, treat the hypothesis as likely a duplicate before investing further — jump straight to `bb-verify`'s duplicate-check step to confirm.
4. If the match is against a *different* program on the same stack, it's not a duplicate risk — it's a technique donor. Adapt the method, don't assume the same payload works verbatim.

## Tier 2 — direct disclosed-report search

If Tier 1 comes back thin, go to source:

- **HackerOne Hacktivity** (public disclosed reports, searchable) — best for recent, high-quality writeups with full request/response detail.
- **Bugcrowd disclosure feed** — similar, smaller corpus.
- **`arkadiyt/bounty-targets-data`** — an hourly-updated dump of every public program's scope across H1/Bugcrowd/Intigriti/YesWeHack/Immunefi. Useful for "is this asset claimed by a program I don't know about" checks before testing something that looks orphaned.

## Tier 3 — methodology and writeup aggregators

For learning a class's exploitation pattern in general (not target-specific), these are already in `install.sh`'s reference clone list (`HowToHunt`) or worth pulling separately:

| Source | Use it for |
|---|---|
| `KathanP19/HowToHunt` | Per-vuln-class checklists — already cloned to `$SHARE` by `install.sh` |
| `HolyBugx/HolyTips` | Notes, writeups, per-class checklists |
| `daffainfo/AllAboutBugBounty` | Bypass + payload reference organized by class |
| `devanshbatham/Awesome-Bugbounty-Writeups` | Categorized writeups by vuln class |
| `OWASP/wstg` | The definitive coverage matrix — cross-check `bb-test/references/owasp-coverage.md` against it if a category feels thin |

Treat these the same as any third-party content: read for method and precedent, never copy a payload verbatim into a report without re-verifying it works against *this* target in *this* context.

## Key/secret verification

If recon or a JS/source leak surfaces something that looks like a live credential, verifying it is the step that turns a candidate into a finding. `streaak/keyhacks` is the reference for the correct per-provider verification call (a specific, minimal, read-only API call per key type — AWS, Stripe, Slack, Twilio, SendGrid). `bbhunt js` already fingerprints and vaults anything it finds to `.secrets/js-secrets.jsonl` rather than printing it — use the minimal verification call only, a single cheap read, never a full test of everything the key can do.

## Using a precedent without just copying it

A disclosed report tells you three things worth separating:

1. **The class and the surface** — what kind of bug, on what kind of endpoint. Always transferable.
2. **The specific technique** — how the author actually triggered it. Transferable as a starting point, not a guarantee; app versions, configs, and defenses differ.
3. **The exact payload string** — least transferable. A payload tuned for one app's parser, WAF, or framework version frequently needs adjustment elsewhere.

Use precedent to skip the "what should I even try" phase, not to skip verification. Every candidate still goes through `bb-verify` regardless of how well-precedented the class is — a known bug class doesn't mean this instance of it is exploitable.

## When precedent research changes the plan

- **Strong precedent on this exact target, same surface, recent**: likely duplicate — verify via `bb-verify`'s duplicate check before spending further budget.
- **Strong precedent on this exact target, different surface or old (pre-dates a stated fix)**: worth a quick check whether the fix actually covers this surface too — fixes are often narrower than they look.
- **Strong precedent on a different target, same stack/framework**: good technique donor — adapt and test.
- **No precedent found anywhere**: either genuinely novel for this context, or the search didn't look in the right place — don't treat an absence of results as confirmation of novelty; it's neutral information, not a green light to skip the usual verification rigor.
