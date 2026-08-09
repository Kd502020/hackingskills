# Asset discovery beyond the subdomain list

`bbhunt recon` runs the pipeline. This is what the stages are for, which ones matter most, and what to do with the output — because the difference between a thin run and a good one is rarely the tooling and almost always which outputs got read.

Contents:

- [The order things are worth](#the-order-things-are-worth)
- [1. Archives](#1-archives)
- [2. Certificates](#2-certificates)
- [3. JavaScript](#3-javascript)
- [4. Dangling DNS](#4-dangling-dns)
- [5. Ports and non-web services](#5-ports-and-non-web-services)
- [6. Bruteforce and permutations](#6-bruteforce-and-permutations)
- [7. Content and parameter discovery](#7-content-and-parameter-discovery)
- [8. Reading the delta](#8-reading-the-delta)
- [Scope, again](#scope-again)

## The order things are worth

Roughly, per unit of effort, on a target other people have already worked:

1. **The delta** — anything that appeared since the last run. Untested by definition.
2. **Archives** — routes deleted from the app but not from the server, and parameter names no crawler will see.
3. **JavaScript** — the endpoint list the SPA knows and the docs do not.
4. **Certificates** — hosts passive DNS never had.
5. **Dangling DNS** — cheap to check, occasionally a clean high.
6. **Content/parameter discovery** — reliable but slow and loud.
7. **Bruteforce** — the loudest, lowest yield per request, and the most likely to annoy a program.

Most people run 6 and 7 and skip 2 and 3. Invert that.

## 1. Archives

`gau` and `waybackurls` pull URLs from the Wayback Machine, Common Crawl, and URLScan. **No packets reach the target** — this is reading a third party's record of it, which is why the scope hook permits those sources directly.

Output: `raw/historical-urls.txt`, already scope-filtered.

What is in there that is nowhere else:

- Routes that were removed from the UI while the handler stayed live. Deprecated is not deleted.
- **Parameter names.** The richest use of this file. A crawler sees the parameters the app currently sends; the archive has every parameter anyone ever sent, including `debug`, `admin`, `test`, and the internal ones.
- Old API versions, in use at the time and still answering.
- Files that were never meant to be linked: `.sql`, `.bak`, `.log`, `.zip`, `.env`, `.git`, `.DS_Store`, config and backup extensions.
- Query strings containing tokens, session identifiers, or keys, captured when someone shared a URL. Treat anything found this way with care — if it is a live credential belonging to a real user, that is Tier 3, not a lead.

Worth doing by hand on the file:

```bash
grep -iE '\.(sql|bak|old|zip|tar|gz|log|env|json|yml|yaml|xml|config|ini)(\?|$)' raw/historical-urls.txt
grep -iE '(api_key|apikey|token|secret|password|passwd|auth|sig|signature)=' raw/historical-urls.txt
unfurl --unique keys < raw/historical-urls.txt | sort -u   # every parameter name ever seen
```

Archives are also the fastest way to date the app: an endpoint present in 2019 and absent now is a candidate for "removed from the router, not from the server".

## 2. Certificates

Every certificate names its hosts. `tlsx` reads the SANs off the hosts already found, and the pipeline pushes the results back through the scope filter and re-resolves anything new — so this widens *discovery* without widening *authorization*.

Output: `raw/cert-names.txt` (everything seen), `raw/cert-new.txt` (in scope and new).

It surfaces what passive DNS misses: internal names on a shared certificate, sister brands, staging and preview environments, and the naming convention itself — one `api-staging-eu-2` tells you to look for `api-staging-us-1`.

`crt.sh` covers the same ground from the CT logs and reaches names that no longer resolve, which is useful because a name in a CT log that does not resolve today may resolve tomorrow, and it tells you what exists internally.

## 3. JavaScript

A single-page app ships its own route table. That is the most complete endpoint list available anywhere, including the docs.

```bash
bbhunt js <eng>              # fetch bundles, extract endpoints and secrets
bbhunt browse <eng> routes /app /settings /billing
```

`bbhunt js` writes `raw/js-endpoints.txt`, and separately `raw/js-api-paths.txt` for the ones matching API-shaped patterns — read that one first. `bbhunt browse routes` is complementary and sometimes better: it drives a real browser, so it catches bundles loaded lazily on a route the crawler never navigated to.

**On secrets.** `bbhunt js` writes full values to `.secrets/js-secrets.jsonl`, which the `Read` tool is denied, and prints only a fingerprint. That is deliberate: the transcript should not become a second copy of the target's leak.

Most keys in a bundle are public by design. A Firebase web config, a Stripe publishable key, a Google Maps key, an analytics token — all of these are *supposed* to be there. Before any of it becomes a finding, establish what the key authorizes:

- Is it a *secret* key in a client bundle (`sk_live_`, a service-account JSON, a private key)? That is a finding on sight.
- Is it a publishable key with server-side restrictions? Check whether the restrictions exist — an unrestricted Google Maps key is a billing-abuse finding, a restricted one is nothing.
- Does the key reach an internal service? Test the least-privileged call you can and stop.

Do not test a discovered key against a third party's API. That is traffic to a system nobody authorized you to touch — the same rule as the scope gate, and the fact that the key came from the target does not extend the target's authorization to Stripe.

Also mine the bundle for: source maps (`.js.map` gives you the original source), commented-out endpoints, feature flags naming unreleased features, internal hostnames, and role or permission constants that describe the authorization model directly.

## 4. Dangling DNS

```bash
bbhunt takeover <eng> --check-http
```

A CNAME pointing at a service where the resource is no longer claimed. Two conditions, and reporting the first without the second is the usual mistake:

1. The CNAME points at a takeover-prone provider.
2. Fetching the host returns *that provider's* "this is unclaimed" page.

`--check-http` does the second. Without it you have a list of CNAMEs, which is not a finding.

**Do not claim the resource.** Registering the bucket or the app name proves the point and also means you now control a hostname belonging to someone else, on infrastructure you have no authorization for, in an account of yours that is now linked to their domain. The CNAME plus the unclaimed fingerprint is the proof; `bbhunt takeover` writes both into the candidate and says so. If a program explicitly asks for a claim as confirmation, that is a Tier 3 — ask, get it in writing.

Also check `NS` delegations to a nameserver nobody is running, and `MX` records pointing at dead mail providers.

## 5. Ports and non-web services

Off by default; `PORTS=1 bbhunt recon <eng>` turns it on, `naabu` on the top 1000.

`cdncheck` runs first and marks CDN-fronted hosts. Port-scanning those hits the CDN edge and tells you about Cloudflare, not the target — a wasted scan and a noisy one.

What is worth finding: admin panels on 8080/8443/9000, databases exposed to the internet, message queues, Kubernetes and Docker APIs, Elasticsearch and Kibana, Jenkins, Grafana, RabbitMQ. Every one of these is a serious finding when unauthenticated, and none appear on 443.

Confirm reachability and authentication requirement, then stop. Do not authenticate to a database you found, do not enumerate its contents, and do not use credentials from anywhere. "Elasticsearch on 9200 responds without authentication" plus the cluster name banner is a complete finding.

## 6. Bruteforce and permutations

`BRUTE=1 bbhunt recon <eng>`. Off by default because it is thousands of DNS queries and the yield on a well-worked target is low.

The pipeline filters candidates **before** resolving them — a DNS query about an out-of-scope host is still a query about a host nobody authorized. `alterx` permutes names that already resolved, which is the higher-yield half: if `api.target.com` exists, `api-dev`, `api2`, `api-staging` and `dev-api` are worth the queries in a way that a generic wordlist is not.

Run it once early, then rely on the delta and on certificates instead of re-running it.

## 7. Content and parameter discovery

```bash
bbhunt content <eng> --url https://host/ --ext json,bak
bbhunt params  <eng> --url 'https://host/api/v1/thing'
```

Both go through the gated request path, so they share the engagement's rate limit and land in the trace — which also means they are slow by construction. At 5/s a 1500-word list is five minutes; a 100k list is not a thing you should start.

`content` calibrates against a guaranteed-miss request first. That matters more than the wordlist: a SPA that answers 200 with the same shell for every unknown path turns an uncalibrated wordlist into thousands of false positives, and calibration is what makes the result readable.

`params` is the higher-value of the two and takes far fewer requests, because it batches names and bisects only the batches that move the response. Undocumented parameters are where debug flags, role overrides, and internal filters live. Point it at the endpoints that matter in `app-model.md` rather than at everything.

Both are Tier 2 — a wordlist against the target is a scanner running, whoever pointed it. Note it in the summary, and re-read the program's stance on automated scanning before a long run.

## 8. Reading the delta

`delta/new-subs.txt` and `delta/new-endpoints.txt` are the highest-value files the pipeline produces, and the reason `bbhunt watch` and `bbhunt auto` exist.

A host that appeared this week has been tested by nobody. A host that has been there two years has been tested by everyone. On a mature program the delta is where essentially all the remaining findings are.

So: run recon on a schedule, and when the delta is non-empty, work it before anything else. `bbhunt auto` makes that routing decision itself — a non-empty delta selects the new-surface phase for the next cycle.

Pair it with the product's changelog every session. New surface and newly-shipped features are the same thing seen from two directions, and the changelog explains *what the new endpoint is for*, which is the part recon cannot tell you.

## Scope, again

Everything here widens what you *find*. Nothing here widens what you are *allowed to touch*, and the two are independent.

The filter runs before any stage that sends packets, and the `PreToolUse` hook re-checks every shell command whatever tool it reaches for. If a certificate names `internal.othercompany.com`, it gets found, filtered out, and dropped — correctly. If a genuinely in-scope host is being rejected, fix `scope.yaml` with evidence from the program page:

```bash
python3 lib/scope_filter.py --scope scope.yaml --check some.host.com
cat raw/subs-inscope.txt.rejected     # what was dropped, and why
```

Read the `.rejected` file at least once per engagement. An over-broad `out_of_scope` pattern silently shrinks the attack surface, and that failure is invisible unless you go looking.
