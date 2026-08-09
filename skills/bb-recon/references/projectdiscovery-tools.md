# ProjectDiscovery toolchain reference

Read when a tool behaves unexpectedly or you need a flag you don't remember. Contents:

- [Install](#install)
- [subfinder](#subfinder) — passive subdomain enumeration
- [dnsx](#dnsx) — resolution, CNAME inspection
- [httpx](#httpx) — HTTP probing and fingerprinting
- [katana](#katana) — crawling, endpoint and parameter discovery
- [nuclei](#nuclei) — template scanning
- [naabu](#naabu) — port scanning
- [Supporting tools](#supporting-tools) — cdncheck, tlsx, alterx, uncover, notify, anew
- [Piping](#piping)

## Install

```bash
for t in subfinder/v2/cmd/subfinder dnsx/cmd/dnsx httpx/cmd/httpx \
         katana/cmd/katana nuclei/v3/cmd/nuclei naabu/v2/cmd/naabu \
         notify/cmd/notify cdncheck/cmd/cdncheck tlsx/cmd/tlsx \
         alterx/cmd/alterx uncover/cmd/uncover; do
  go install -v github.com/projectdiscovery/$t@latest
done
go install -v github.com/tomnomnom/anew@latest
```

Alternatively `pdtm` (ProjectDiscovery Tool Manager) installs and updates the whole suite. Go 1.21+ required; binaries land in `$GOPATH/bin`.

## subfinder

Passive only — it queries third-party sources and sends nothing to the target.

```bash
subfinder -d example.com -silent -o subs.txt
subfinder -dL roots.txt -all -silent -o subs.txt      # all sources, needs API keys
subfinder -d example.com -recursive -silent
```

| Flag | Effect |
|---|---|
| `-all` | Use every configured source. Much better coverage, needs keys. |
| `-dL` | Read root domains from a file. |
| `-recursive` | Recurse on found subdomains. Slower, finds deeper assets. |
| `-silent` | Hostnames only, no banner — required for piping. |
| `-nW` | Drop wildcard-resolving hosts. |

API keys go in `~/.config/subfinder/provider-config.yaml`. Free tiers at VirusTotal, SecurityTrails, Shodan, Censys, and GitHub cover most of the value. Without keys you're running maybe a third of the sources — say so when reporting coverage.

## dnsx

```bash
dnsx -l subs.txt -silent -a -resp -o resolved.txt
dnsx -l subs.txt -silent -cname -resp                  # dangling CNAME hunting
dnsx -l subs.txt -silent -wd example.com -wt 20        # wildcard filtering
```

`-cname -resp` is worth a dedicated pass. A CNAME pointing at a deprovisioned S3 bucket, Heroku app, or Azure resource is a subdomain takeover, and it's one of the few things recon finds that's close to a finding on its own — though it still goes through `bb-verify`.

`-wd` detects wildcard DNS, where every random subdomain resolves. Without it a wildcard domain inflates your host list with hundreds of identical phantoms.

## httpx

```bash
httpx -l resolved.txt -silent -json -o httpx.jsonl \
  -status-code -title -tech-detect -web-server -content-length \
  -follow-redirects -rate-limit 5 -H "X-Bug-Bounty: handle"
```

| Flag | Why |
|---|---|
| `-tech-detect` | Wappalyzer fingerprints. Drives template selection later — the highest-value flag here. |
| `-json` / `-jsonl` | Structured output. Always prefer over text for anything downstream. |
| `-rate-limit` | Requests per second. Set from `scope.yaml`. |
| `-H` | Identifying header. Send it. |
| `-favicon` | Favicon hash — clusters hosts running the same app. |
| `-screenshot` | Headless screenshots. Expensive but fast to triage visually. |
| `-mc` / `-fc` | Match / filter status codes. `-fc 404,403` cuts noise. |
| `-csp-probe` `-tls-probe` | Pulls extra hostnames out of CSP headers and TLS SANs. |

`-follow-redirects` sends requests to redirect destinations — re-check those against the scope filter. See `scope-rules.md`.

## katana

```bash
katana -list live.txt -jc -kf all -silent -rate-limit 5 -o endpoints.txt
katana -u https://app.example.com -headless -jc -d 3 -silent
katana -list live.txt -f qurl -silent                  # only URLs with parameters
```

| Flag | Why |
|---|---|
| `-jc` | Parse JavaScript for endpoints. Where most of the interesting routes come from. |
| `-kf all` | Read `robots.txt`, `sitemap.xml`, and other known files. |
| `-headless` | Real browser. Mandatory for SPAs — without it you get the shell and no routes. |
| `-d` | Crawl depth. 3 is a reasonable default; deeper gets slow fast. |
| `-f qurl` | Output only parameterized URLs — the input to parameter testing. |
| `-fs fqdn` | Keep crawl scoped to the same FQDN. |

Parameters matter more than paths. `-f qurl` output is the highest-value artifact this stage produces.

## nuclei

```bash
nuclei -l live.txt -silent -jsonl -o nuclei.jsonl \
  -severity medium,high,critical -rate-limit 5 -retries 2
nuclei -l wordpress-hosts.txt -tags wordpress -severity high,critical
nuclei -l live.txt -t ~/nuclei-templates/http/exposures/ -silent
```

| Flag | Why |
|---|---|
| `-severity` | Start at medium+. Low and info are where the false positives live. |
| `-tags` | Select templates by technology. Pair with `-tech-detect` output. |
| `-jsonl` | Structured output for downstream dedup. |
| `-rate-limit` | Per second, global. |
| `-retries` | 2 catches transient failures without doubling load. |
| `-eid` / `-etags` | Exclude template IDs or tags that consistently misfire on your targets. |
| `-nt` | New templates only — useful on scheduled re-runs. |

Run `nuclei -update-templates` before a session. Maintain a personal exclusion list: templates that produce noise on your programs cost you attention every single run.

**Nuclei output is never a finding.** Every hit is an unverified lead. It goes to `bb-verify`.

## naabu

```bash
naabu -list resolved.txt -top-ports 1000 -silent -rate 500 -o ports.txt
naabu -host example.com -p 80,443,8080,8443 -silent
```

Only run when the program's scope covers infrastructure and not just web apps — many are web-only, and port scanning is out of scope. On shared hosting or a CDN you're scanning someone else's box. Check `cdncheck` first.

## Supporting tools

**cdncheck** — flags whether a host sits behind a CDN/WAF. Run before naabu; port scanning a CDN edge tells you about Cloudflare, not the target.

```bash
cdncheck -i resolved.txt -resp
```

**tlsx** — pulls SANs out of certificates, which often names hosts no other source knows about.

```bash
tlsx -l resolved.txt -san -cn -silent
```

**alterx** — permutation generation for active brute-forcing. Feed to dnsx. Only worth it when passive sources are exhausted, and only where active enumeration is allowed.

```bash
alterx -l subs.txt -silent | dnsx -silent -o brute-resolved.txt
```

**uncover** — queries Shodan/Censys/Fofa for assets by fingerprint rather than by domain. Finds things not reachable from the DNS tree.

```bash
uncover -q 'ssl:"example.com"' -silent
```

**notify** — delivery to Slack/Discord/Telegram. Configure in `~/.config/notify/provider-config.yaml`.

```bash
cat delta/new-subs.txt | notify -silent -bulk
```

**anew** — appends only lines not already in the target file, and prints only those. The whole diff mechanism in one command.

```bash
cat subs.txt | anew state/known-subs.txt > delta/new.txt
```

## Piping

The whole chain composes, which is a real advantage — but only pipe after you've validated each stage separately on your own targets.

```bash
subfinder -dL roots.txt -all -silent \
  | python scripts/scope_filter.py --scope scope.yaml --input /dev/stdin \
  | dnsx -silent \
  | httpx -silent -rate-limit 5 -H "X-Bug-Bounty: handle" \
  | nuclei -silent -severity high,critical -jsonl
```

Two cautions. The scope filter must sit before anything that sends packets — never after. And a full pipe gives you no intermediate artifacts, so when something looks wrong you can't tell which stage produced it. For scheduled runs write each stage to disk; save pipes for interactive work.
