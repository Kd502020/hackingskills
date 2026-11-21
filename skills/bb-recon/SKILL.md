---
name: bb-recon
description: Run scope-safe reconnaissance for bug bounty or contracted pentest engagements using the ProjectDiscovery toolchain (subfinder, dnsx, httpx, katana, nuclei, notify) and produce a diffed attack-surface map. Use this skill whenever the user mentions recon, reconnaissance, attack surface, subdomain enumeration, asset discovery, "new scope dropped", checking what changed on a program, or points at a bug bounty program or target domain and wants to know what's there — even if they don't say the word "recon". Also use it when they ask to build, fix, or schedule a recon pipeline.
---

# Bug bounty recon

Recon is a pipeline, not a conversation. Your job is mostly to run the right tools in the right order with the right limits, then hand back a structured surface map and a diff. Resist the urge to reason your way through this — the model's value here is in scoping, filtering, and interpreting, not in deciding whether `httpx` should run before `nuclei`.

The failure mode to avoid: producing a huge pile of output that *looks* thorough. More subdomains is not more signal. A run that surfaces four genuinely new endpoints beats one that dumps 3,000 hosts the user will never read.

## Before anything runs

Check for `scope.yaml` in the working directory. If it isn't there, stop and create one with the user — do not start enumerating.

These skills support two engagement types, and the authorization evidence differs.

**Bug bounty** — authorization is the public program page:

```yaml
program: example-corp
engagement_type: bug_bounty
authorized_by: "https://hackerone.com/example-corp"   # required
in_scope: ["*.example.com"]
out_of_scope: ["*.staging.example.com", "legacy.example.com"]
rules_of_engagement:
  max_requests_per_second: 5
  identifying_header: "X-Bug-Bounty: myhandle"
  active_scanning_allowed: true
```

**Contracted pentest** — authorization is a signed document, and it expires:

```yaml
program: acme-corp-q3
engagement_type: pentest
authorized_by: "SoW-2026-0418, signed 2026-07-30 by J. Okonkwo (CTO)"
testing_window: { start: 2026-08-01, end: 2026-08-22 }   # required
emergency_contact: "soc@acme.example, +234-xxx"          # required
in_scope: ["*.acme.example"]
out_of_scope: ["prod-db.acme.example"]
rules_of_engagement:
  max_requests_per_second: 10
  identifying_header: "X-Pentest: acme-q3-yourname"
  active_scanning_allowed: true
```

The pentest fields are enforced, not decorative — `scope_filter.py` refuses to run before the window opens or after it closes, and refuses to run at all without a named emergency contact. A closed window means authorization has expired; get a written extension, don't assume goodwill.

Two more things to settle with a pentest client before the first packet, and to record in the file: whether they want the identifying header (some want the SOC blind to test it as a live exercise — that's their call to make explicitly), and who gets called if something breaks.

Two things to raise if they aren't already in the file:

- **Third-party assets.** Many programs put things like `*.zendesk.com` or a status page inside a wildcard that they don't actually own. Enumeration will find them. They belong in `out_of_scope`.
- **`active_scanning_allowed: false`.** Some programs forbid automated scanning outright. If it's false, run the passive stages only and tell the user which stages you skipped and why.

Read `references/scope-rules.md` before writing or editing a scope file — it covers the patterns that cause real out-of-scope incidents.

## Pipeline

Run these in order. Each stage narrows the set; running them out of order is how people end up firing 9,000 nuclei templates at dead hosts.

### 1. Passive enumeration (no packets to the target)

```bash
subfinder -dL scope-roots.txt -all -silent -o raw/subs-passive.txt
```

Passive sources need no authorization and cost the target nothing, so always start here. `-all` requires API keys in `~/.config/subfinder/provider-config.yaml`; if they're missing, say so — results will be materially thinner without them.

### 2. Scope filter (deterministic, before any active step)

```bash
python scripts/scope_filter.py --scope scope.yaml --input raw/subs-passive.txt --output raw/subs-inscope.txt
```

This is a hard gate, not advice. Run it before *anything* touches the network. Never hand an unfiltered list to a probing tool, and never decide scope membership by eyeballing hostnames — an out-of-scope pattern beats an in-scope wildcard and the script encodes that.

### 3. Resolve

```bash
dnsx -l raw/subs-inscope.txt -silent -a -resp -o raw/resolved.txt
```

Drops dead entries so later stages don't waste time. Also flags dangling CNAMEs, which are worth a look on their own.

### 4. Probe

```bash
httpx -l raw/resolved.txt -silent -json -o raw/httpx.jsonl \
  -status-code -title -tech-detect -web-server -content-length \
  -follow-redirects -rate-limit 5 -H "X-Bug-Bounty: myhandle"
```

Rate limit and identifying header come from `scope.yaml`, not from these defaults. The header matters: it's how a target's security team tells your traffic from an actual attack, and it's the difference between a polite email and a ban.

`-tech-detect` is doing real work here — it's what lets stage 6 be selective.

### 5. Crawl

```bash
katana -list raw/live.txt -jc -kf all -silent -rate-limit 5 -o raw/endpoints.txt
```

Endpoints and parameters are where bugs live; hostnames are just addresses. If the app is a SPA, add `-headless` — otherwise you'll get the shell and none of the routes.

### 5b. Crawl what katana cannot see — the SPA itself

If `-tech-detect` found React, Vue, Angular, Next, or the crawl returned an app
shell and almost no routes, katana has given you the wrapper and none of the
application. Use the browser:

```bash
bbhunt browse <eng> routes /app /dashboard /settings /billing /admin
```

This drives a real Chromium, records every XHR and fetch the application makes,
and prints the distinct routes with their status codes. It is the difference
between an endpoint list you guessed and the one the app actually calls,
including the parameter names — and those names are what `bb-test` reasons
about. Output appends to `raw/browser-routes.jsonl`.

The scope gate runs inside the browser via request interception, so a
third-party script cannot pull the session off-scope; blocked hosts are counted
and reported. Full flags in `bb-operate/references/tooling.md`.

### 6. Template scan — selective

```bash
nuclei -l raw/live.txt -silent -jsonl -o raw/nuclei.jsonl \
  -severity medium,high,critical -rate-limit 5 -retries 2
```

Two rules that matter more than the flags:

- **Filter by tech first.** Group hosts by what `-tech-detect` found and run matching template sets against each group — WordPress templates at WordPress, Spring templates at Java apps. Blasting every template at every host is slow, loud, and mostly produces informational noise.
- **Skip `-severity low,info` on the first pass.** They're where the false positive rate lives. Come back for them only if the medium+ pass is empty and the user asks.

Nuclei output is a *lead*, never a finding. Everything it produces goes to the `bb-verify` skill before it goes anywhere near a report.

### 7. Diff and store

Compare against the previous run's state and emit only what changed:

```bash
cat raw/subs-inscope.txt | anew state/known-subs.txt > delta/new-subs.txt
```

New assets are the whole point of re-running. A host that's been there for six months has been looked at by everyone; one that appeared yesterday has not.

Write a `surface.json` capturing hosts, tech, endpoints, and params, plus a `delta/` directory with just the changes. Keep the raw tool output on disk but don't put it in front of the user.

## Precedent research

Before — or alongside — committing a session's budget to a hypothesis, check whether someone's already found something like it, on this target or a structurally similar one. Full workflow (tiered research order, preview.is-equivalent fast-research usage, fallback aggregator sources, and key-verification guidance) is in `references/precedent-research.md`. This is also a good moment to pull `bb-verify`'s duplicate-check step earlier than its usual place in the sequence — finding out a bug class is already well-trodden on this target before investing three hours in it beats finding out after.

## What to hand back

A short written summary — not the raw files:

- How many assets are in scope, how many are new since last run
- The new ones, with tech fingerprint, and why each is or isn't interesting
- Anything anomalous: dangling CNAME, dev/staging naming that's still in scope, an unusual port, an admin panel, a stack version that's visibly old
- Nuclei hits as *leads*, clearly labeled as unverified
- Any assets excluded by the scope filter, so the user can check the filter isn't over-broad

Then stop. Recon ends at the map — it does not test anything.

Next is `bb-understand`, which builds a model of what the application actually does — roles, object ownership, state machines, auth mechanism, stack. That model is a prerequisite for `bb-test`, because without it testing is limited to the classes a scanner also finds.

Say which assets look most worth modelling and what credentials the user will need to line up (at least two accounts for authenticated testing), then hand off rather than continuing.

## Scheduling and continuous coverage

For continuous coverage, the pipeline runs on cron and pipes the delta to `notify`:

```bash
0 */6 * * * cd ~/hunt/example-corp && ./recon.sh 2>&1 | tee -a logs/recon.log
```

Only notify on the delta. A notification that fires every six hours with the same 400 hosts gets muted within a week, and then it's worse than nothing.

## Anti-patterns

- Running everything against everything because the tools are fast. Speed is why people generate noise, not a defense against it.
- Adding a stage before you've checked the previous one produces signal on *your* targets. Build up: subfinder → httpx → nuclei (high/critical). Run it on three programs. Count real findings against false positives. Only then add a layer.
- Treating a nuclei hit as a finding. It's a hypothesis with a template attached.
- Enumerating a wildcard and assuming everything under it is fair game. See `references/scope-rules.md`.

## Reference files

- `references/scope-rules.md` — scope edge cases, wildcard traps, third-party assets. Read before writing a scope file.
- `references/projectdiscovery-tools.md` — per-tool flag reference and install notes. Read when a tool behaves unexpectedly or you need a flag you don't remember.
- `references/asset-discovery.md` — what the pipeline stages are for and which outputs are worth reading: archives, certificates, JavaScript, dangling DNS, ports, bruteforce, content and parameter discovery, and how to read the delta. Read it after your first `bbhunt recon`, when you have output in `raw/` and need to know which file to open first.
- `references/precedent-research.md` — finding disclosed findings fast before sinking hours into a hypothesis. Read it whenever a hypothesis feels plausible but you haven't checked whether it's already been reported.
- `scripts/scope_filter.py` — deterministic in/out-of-scope filter. Always use it; never substitute judgment.
