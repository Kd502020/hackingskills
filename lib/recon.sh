#!/usr/bin/env bash
# Scope-filtered recon pipeline. Every stage that touches the network runs
# only on hosts the filter has already approved.
#
# Stages are individually optional: each checks for its tool and says what was
# lost when it is missing, rather than failing the run or — worse — succeeding
# quietly with less coverage. `bbhunt check` lists what is absent before you
# start. Skip stages explicitly with SKIP="brute ports fuzz".
#
# Env: ENG_ROOT RATE ID_HEADER ACTIVE SCOPE_FILTER
#      BRUTE=1   DNS bruteforce and permutations (loud, off by default)
#      PORTS=1   port discovery beyond 80/443
#      SKIP=...  space-separated stage names to skip
set -uo pipefail

R="${ENG_ROOT:?}"; RATE="${RATE:-5}"; ACTIVE="${ACTIVE:-1}"
SHARE="${BBHUNT_SHARE:-$HOME/.bbhunt}"
LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HDR_ARGS=(); [ -n "${ID_HEADER:-}" ] && HDR_ARGS=(-H "$ID_HEADER")
cd "$R"; mkdir -p raw delta state

say()  { printf '\n\033[34m▸ %s\033[0m\n' "$1"; }
skip() { printf '\033[90m     skipped: %s\033[0m\n' "$1"; }
lost() { printf '\033[33m     %s not installed — %s\033[0m\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
want() { case " ${SKIP:-} " in *" $1 "*) return 1;; esac; return 0; }

# Anaconda (and pip) ship a Python HTTP client that is also called `httpx` and
# wins on PATH. It does not speak -l/-silent/-json, so the probe stage silently
# produces nothing and every downstream stage sees zero hosts. Resolve the
# ProjectDiscovery binary explicitly instead of trusting PATH order.
# NB: probe via command substitution, not a pipe into `grep -q`. Under
# `set -o pipefail` grep exits on first match, the tool takes SIGPIPE, and the
# pipeline returns 141 — so a successful match reads as a failure.
is_pd_httpx() {
  [ -x "$1" ] || return 1
  case "$("$1" -version 2>&1 || true)" in *[Pp]roject[Dd]iscovery*) return 0;; esac
  return 1
}
HTTPX="$(command -v httpx || true)"
if ! is_pd_httpx "$HTTPX"; then
  for c in /usr/local/bin/httpx "$HOME/go/bin/httpx" /opt/homebrew/bin/httpx; do
    if is_pd_httpx "$c"; then HTTPX="$c"; break; fi
  done
fi
if ! is_pd_httpx "$HTTPX"; then
  printf '\033[31m  ✗ ProjectDiscovery httpx not found (a python "httpx" does not count)\033[0m\n'
  exit 1
fi

# Filter a file of hosts. The only decision-maker is scope_filter.
filter_hosts() {  # <in> <out>
  python3 "$SCOPE_FILTER" --scope scope.yaml --input "$1" --output "$2" 2>/dev/null
}

# Filter a file of full URLs on their host, keeping the path. Used by every
# stage that produces URLs rather than names — the scan stages need the path.
filter_urls() {  # <in> <out>
  [ -s "$1" ] || { : > "$2"; return 0; }
  SCOPE_LIB="$(dirname "$SCOPE_FILTER")" IN="$1" OUT="$2" python3 - <<'EOF'
import os, sys, pathlib
sys.path.insert(0, os.environ["SCOPE_LIB"])
from scope_filter import Scope, normalize
sc = Scope(pathlib.Path("scope.yaml"))
kept, dropped = set(), 0
for ln in pathlib.Path(os.environ["IN"]).read_text(errors="replace").splitlines():
    u = ln.strip()
    if not u:
        continue
    host = normalize(u)
    if host and sc.check(host)[0]:
        kept.add(u)
    else:
        dropped += 1
pathlib.Path(os.environ["OUT"]).write_text("\n".join(sorted(kept)) + ("\n" if kept else ""))
if dropped:
    print(f"     \033[33m{dropped} URL(s) dropped as out-of-scope\033[0m")
EOF
}

# ───────────────────────────────────────────────────────── 1  passive

say "1/14  passive enumeration (no packets to target)"
subfinder -dL scope-roots.txt -all -silent -o raw/subs-subfinder.txt 2>/dev/null \
  || subfinder -dL scope-roots.txt -silent -o raw/subs-subfinder.txt
echo "     subfinder: $(wc -l < raw/subs-subfinder.txt)"

if want amass && have amass; then
  # Passive only. Active amass brute-forces and zone-walks, which is a
  # different consent question and is covered by the BRUTE stage below.
  timeout 300 amass enum -passive -df scope-roots.txt -silent \
    -o raw/subs-amass.txt 2>/dev/null || true
  echo "     amass:     $(wc -l < raw/subs-amass.txt 2>/dev/null || echo 0)"
elif want amass; then
  lost amass "one fewer passive source"
fi

cat raw/subs-subfinder.txt raw/subs-amass.txt 2>/dev/null \
  | sort -u > raw/subs-passive.txt
echo "     combined:  $(wc -l < raw/subs-passive.txt)"

# ───────────────────────────────────────────────────── 2  scope filter

say "2/14  scope filter (hard gate — nothing proceeds unfiltered)"
python3 "$SCOPE_FILTER" --scope scope.yaml \
  --input raw/subs-passive.txt --output raw/subs-inscope.txt || exit 1

# The authorized targets are in scope by definition, but passive enumeration
# returns subdomains *of* them and frequently not the hosts themselves. On an
# exact-host scope that leaves the pipeline with nothing to probe and the run
# reports a clean zero. Seed them — still through the filter, which stays the
# only thing that decides.
filter_hosts scope-roots.txt raw/roots-inscope.txt >/dev/null 2>&1 || true
[ -s raw/roots-inscope.txt ] && cat raw/roots-inscope.txt >> raw/subs-inscope.txt
sort -u raw/subs-inscope.txt -o raw/subs-inscope.txt
wc -l < raw/subs-inscope.txt | xargs echo "     in scope:"

if [ "$ACTIVE" != "1" ]; then
  printf '\n\033[33m  active_scanning_allowed=false — stopping after passive stages.\033[0m\n'
  cp raw/subs-inscope.txt delta/new-subs.txt 2>/dev/null || true
  exit 0
fi

# ─────────────────────────────────────────── 3  permutations + brute

say "3/14  permutations and DNS bruteforce"
if ! want brute || [ "${BRUTE:-0}" != "1" ]; then
  skip "BRUTE=1 not set (this stage is loud: thousands of DNS queries)"
elif ! have dnsx; then
  lost dnsx "no bruteforce"
else
  : > raw/brute-candidates.txt
  if have alterx; then
    # Permutations of what already resolved: dev-api, api-staging, api2.
    alterx -l raw/subs-inscope.txt -silent 2>/dev/null \
      | head -200000 >> raw/brute-candidates.txt || true
    echo "     alterx permutations: $(wc -l < raw/brute-candidates.txt)"
  else
    lost alterx "no permutations, wordlist only"
  fi
  WL="$SHARE/SecLists/Discovery/DNS/subdomains-top1million-20000.txt"
  if [ -f "$WL" ]; then
    while read -r root; do
      [ -n "$root" ] && sed "s|\$|.$root|" "$WL" >> raw/brute-candidates.txt
    done < scope-roots.txt
  fi
  sort -u raw/brute-candidates.txt -o raw/brute-candidates.txt
  # Filter BEFORE resolving: a DNS query for an out-of-scope name is still a
  # query about a host we were not authorized to investigate.
  filter_hosts raw/brute-candidates.txt raw/brute-inscope.txt || true
  echo "     candidates in scope: $(wc -l < raw/brute-inscope.txt 2>/dev/null || echo 0)"
  if have puredns && [ -f "$SHARE/resolvers.txt" ]; then
    puredns resolve raw/brute-inscope.txt -r "$SHARE/resolvers.txt" \
      -q --write raw/brute-resolved.txt 2>/dev/null || true
  else
    dnsx -l raw/brute-inscope.txt -silent -o raw/brute-resolved.txt 2>/dev/null || true
  fi
  n=$(wc -l < raw/brute-resolved.txt 2>/dev/null || echo 0)
  echo "     resolved: $n"
  [ "$n" -gt 0 ] && cat raw/brute-resolved.txt >> raw/subs-inscope.txt
  sort -u raw/subs-inscope.txt -o raw/subs-inscope.txt
fi

# ──────────────────────────────────────────────────────── 4  resolve

say "4/14  resolve"
dnsx -l raw/subs-inscope.txt -silent -a -resp -o raw/resolved.txt
dnsx -l raw/subs-inscope.txt -silent -cname -resp -o raw/cnames.txt 2>/dev/null || true
cut -d' ' -f1 raw/resolved.txt | sort -u > raw/live-hosts.txt
wc -l < raw/live-hosts.txt | xargs echo "     resolving:"

# ────────────────────────────────────────────── 5  certificate SANs

say "5/14  certificate SAN mining (second wave)"
if ! want certs; then
  skip "SKIP"
elif ! have tlsx; then
  lost tlsx "no cert-derived hosts"
else
  # Certificates name hosts that passive DNS never saw — internal names, sister
  # brands, staging. Everything found goes back through the filter, so this
  # widens discovery without widening authorization.
  tlsx -l raw/live-hosts.txt -san -cn -silent -resp-only -rate-limit "$RATE" \
    -o raw/cert-names.raw.txt 2>/dev/null || true
  tr -d '[]*' < raw/cert-names.raw.txt 2>/dev/null | sed 's/^\.//' \
    | grep -E '^[a-z0-9]' | sort -u > raw/cert-names.txt || : > raw/cert-names.txt
  echo "     names on certificates: $(wc -l < raw/cert-names.txt)"
  filter_hosts raw/cert-names.txt raw/cert-inscope.txt || true
  comm -13 raw/subs-inscope.txt <(sort -u raw/cert-inscope.txt) > raw/cert-new.txt 2>/dev/null || : > raw/cert-new.txt
  n=$(wc -l < raw/cert-new.txt 2>/dev/null || echo 0)
  echo "     new in-scope hosts from certs: $n"
  if [ "$n" -gt 0 ]; then
    dnsx -l raw/cert-new.txt -silent -a -resp -o raw/cert-resolved.txt 2>/dev/null || true
    cut -d' ' -f1 raw/cert-resolved.txt 2>/dev/null >> raw/live-hosts.txt
    cat raw/cert-new.txt >> raw/subs-inscope.txt
    sort -u raw/live-hosts.txt -o raw/live-hosts.txt
    sort -u raw/subs-inscope.txt -o raw/subs-inscope.txt
    echo "     live host count now: $(wc -l < raw/live-hosts.txt)"
  fi
fi

# ────────────────────────────────────────── 6  CDN check + port scan

say "6/14  CDN classification and port discovery"
if have cdncheck; then
  cdncheck -l raw/live-hosts.txt -silent -resp -o raw/cdn.txt 2>/dev/null || true
  echo "     CDN-fronted: $(wc -l < raw/cdn.txt 2>/dev/null || echo 0) (port scanning these hits the CDN, not the origin)"
else
  lost cdncheck "port scans may be aimed at CDN edges"
fi

if ! want ports || [ "${PORTS:-0}" != "1" ]; then
  skip "PORTS=1 not set (default: web ports only)"
elif ! have naabu; then
  lost naabu "no non-web services discovered"
else
  # Top ports only. A full 65k sweep is a different conversation with the
  # program, and the interesting services are almost never above the top 1000.
  naabu -list raw/live-hosts.txt -top-ports 1000 -silent -rate "$((RATE * 20))" \
    -o raw/ports.txt 2>/dev/null || true
  echo "     open ports: $(wc -l < raw/ports.txt 2>/dev/null || echo 0)"
  # Non-web ports are where the forgotten admin panels live.
  grep -vE ':(80|443)$' raw/ports.txt 2>/dev/null | sort -u > raw/ports-nonweb.txt || true
  echo "     non-web:    $(wc -l < raw/ports-nonweb.txt 2>/dev/null || echo 0)"
fi

# ────────────────────────────────────────────────────────── 7  probe

say "7/14  probe (rate ${RATE}/s)"
PROBE_IN=raw/live-hosts.txt
if [ -s raw/ports.txt ]; then
  cat raw/live-hosts.txt raw/ports.txt | sort -u > raw/probe-input.txt
  PROBE_IN=raw/probe-input.txt
fi
"$HTTPX" -l "$PROBE_IN" -silent -json -o raw/httpx.jsonl \
  -status-code -title -tech-detect -web-server -content-length \
  -favicon -jarm -cdn -location -method \
  -follow-redirects -rate-limit "$RATE" "${HDR_ARGS[@]}"
python3 -c "
import json
urls=[]
for ln in open('raw/httpx.jsonl'):
    try: urls.append(json.loads(ln)['url'])
    except Exception: pass
open('raw/live-urls.txt','w').write('\n'.join(sorted(set(urls))))
print('     live:', len(set(urls)))
" 2>/dev/null || touch raw/live-urls.txt

# ────────────────────────────────────────────── 8  historical URLs

say "8/14  historical URLs (archives — no packets to target)"
: > raw/historical.raw.txt
if want history && have gau; then
  # Archives hold routes that were deleted from the app but not from the
  # server, and parameter names no crawler will ever see. Consistently the
  # single largest source of endpoints in this pipeline.
  timeout 600 gau --subs --threads 5 --o raw/gau.txt < scope-roots.txt 2>/dev/null \
    || while read -r d; do [ -n "$d" ] && timeout 180 gau --subs "$d" >> raw/gau.txt 2>/dev/null; done < scope-roots.txt
  cat raw/gau.txt >> raw/historical.raw.txt 2>/dev/null || true
  echo "     gau:         $(wc -l < raw/gau.txt 2>/dev/null || echo 0)"
elif want history; then
  lost gau "no archive URLs — this is the biggest single loss in the pipeline"
fi
if want history && have waybackurls; then
  while read -r d; do
    [ -n "$d" ] && timeout 180 waybackurls "$d" >> raw/wayback.txt 2>/dev/null
  done < scope-roots.txt
  cat raw/wayback.txt >> raw/historical.raw.txt 2>/dev/null || true
  echo "     waybackurls: $(wc -l < raw/wayback.txt 2>/dev/null || echo 0)"
fi
sort -u raw/historical.raw.txt -o raw/historical.raw.txt 2>/dev/null || true
filter_urls raw/historical.raw.txt raw/historical-urls.txt
echo "     in scope:    $(wc -l < raw/historical-urls.txt 2>/dev/null || echo 0)"

# ────────────────────────────────────────────────────────── 9  crawl

say "9/14  crawl for endpoints and parameters"
# katana defaults to -field-scope rdn (root domain), so a seed of www.target.com
# licenses it to crawl every *.target.com it finds a link to. On an exact-host
# scope that is out-of-scope traffic, sent before the filter ever sees it. Pin
# the crawl to the authorized hosts, then filter the output as well.
# -fs fqdn pins the crawl to the seed's exact hostname. Do NOT also pass -cs
# with a host regex: -cs is matched against the whole URL, so a `^host$`
# pattern matches nothing and the crawl silently returns zero endpoints.
katana -list raw/live-urls.txt -jc -kf all -silent -rate-limit "$RATE" \
  -fs fqdn -d 3 \
  -o raw/katana.txt 2>/dev/null || touch raw/katana.txt
echo "     crawled: $(wc -l < raw/katana.txt)"

# Belt and braces: anything that still escaped the crawler's own scoping is
# dropped here rather than carried into the scan stage.
cat raw/katana.txt raw/historical-urls.txt 2>/dev/null \
  | sort -u > raw/endpoints.raw.txt
filter_urls raw/endpoints.raw.txt raw/endpoints.txt
cp raw/endpoints.txt raw/all-urls.txt
echo "     endpoints (crawl + archive): $(wc -l < raw/endpoints.txt)"

# ────────────────────────────────────────────────── 10  JS analysis

say "10/14  JavaScript analysis"
grep -iE '\.(js|mjs)(\?|$)' raw/endpoints.txt 2>/dev/null | sort -u > raw/js-urls.txt || : > raw/js-urls.txt
if want js && have subjs && [ -s raw/live-urls.txt ]; then
  # subjs finds bundles referenced by the pages themselves, which the archive
  # list misses for anything shipped after the last crawl.
  head -100 raw/live-urls.txt | timeout 300 subjs 2>/dev/null >> raw/js-urls.txt || true
  sort -u raw/js-urls.txt -o raw/js-urls.txt
fi
echo "     JS files: $(wc -l < raw/js-urls.txt)"

if want js && have jsluice && [ -s raw/js-urls.txt ]; then
  # jsluice parses the AST rather than grepping, so it resolves paths built by
  # concatenation — which is most of them in a bundled app.
  : > raw/js-bodies.txt
  head -60 raw/js-urls.txt | while read -r u; do
    timeout 20 curl -sk --max-time 15 "${HDR_ARGS[@]}" "$u" 2>/dev/null \
      | jsluice urls 2>/dev/null
  done > raw/jsluice.jsonl || true
  python3 -c "
import json
seen=set()
for ln in open('raw/jsluice.jsonl',errors='replace'):
    try: seen.add(json.loads(ln).get('url',''))
    except Exception: pass
seen.discard('')
open('raw/js-endpoints.txt','w').write('\n'.join(sorted(seen)))
print('     jsluice endpoints:', len(seen))
" 2>/dev/null || true
elif want js; then
  skip "jsluice absent — run 'bbhunt js <eng>' for the in-process extractor"
fi

# ────────────────────────────────────────────────── 11  parameters

say "11/14  parameters"
grep '?' raw/endpoints.txt 2>/dev/null | sort -u > raw/params.txt || touch raw/params.txt
if have unfurl && [ -s raw/params.txt ]; then
  unfurl --unique keys < raw/params.txt > raw/param-names.txt 2>/dev/null || true
  echo "     distinct parameter names: $(wc -l < raw/param-names.txt 2>/dev/null || echo 0)"
fi
echo "     URLs with parameters: $(wc -l < raw/params.txt)"

# ────────────────────────────────────────────── 12  template scan

say "12/14  targeted template scan (medium+ only — leads, not findings)"
nuclei -l raw/live-urls.txt -silent -jsonl -o raw/nuclei.jsonl \
  -severity medium,high,critical -rate-limit "$RATE" -retries 2 2>/dev/null || true
echo "     leads: $([ -f raw/nuclei.jsonl ] && wc -l < raw/nuclei.jsonl || echo 0)  (all unverified)"

# Exposures are severity-tagged low but are frequently the highest-value hit in
# a run: a .git directory or an exposed .env is not a "low".
nuclei -l raw/live-urls.txt -silent -jsonl -o raw/nuclei-exposures.jsonl \
  -tags exposure,config,backup,logs,debug -rate-limit "$RATE" 2>/dev/null || true
echo "     exposures: $([ -f raw/nuclei-exposures.jsonl ] && wc -l < raw/nuclei-exposures.jsonl || echo 0)"

# ──────────────────────────────────────────────── 13  takeover check

say "13/14  dangling DNS"
python3 "$LIB/discover.py" --engagement "$R" takeover 2>/dev/null \
  | grep -vE '^\s*$' | tail -20 || skip "takeover check failed"

# ─────────────────────────────────────────────────────────── 14  diff

say "14/14  diff against previous run"
touch state/known-subs.txt state/known-endpoints.txt
anew state/known-subs.txt < raw/subs-inscope.txt > delta/new-subs.txt
anew state/known-endpoints.txt < raw/endpoints.txt > delta/new-endpoints.txt
echo "     new hosts: $(wc -l < delta/new-subs.txt)  new endpoints: $(wc -l < delta/new-endpoints.txt)"

python3 - <<'PY'
import json, pathlib
hosts=[]
p=pathlib.Path('raw/httpx.jsonl')
if p.exists():
    for ln in p.read_text(errors="replace").splitlines():
        try:
            d=json.loads(ln)
            hosts.append({'url':d.get('url'),'status':d.get('status_code'),
                          'title':d.get('title'),'tech':d.get('tech'),
                          'server':d.get('webserver'),'cdn':d.get('cdn_name'),
                          'favicon':d.get('favicon'),'location':d.get('location')})
        except Exception: pass

def count(f):
    q = pathlib.Path(f)
    return len([l for l in q.read_text(errors="replace").splitlines() if l.strip()]) if q.exists() else 0

summary = {k: count(f) for k, f in {
    'hosts_in_scope': 'raw/subs-inscope.txt',
    'live_hosts': 'raw/live-hosts.txt',
    'live_urls': 'raw/live-urls.txt',
    'endpoints': 'raw/endpoints.txt',
    'historical_urls': 'raw/historical-urls.txt',
    'js_files': 'raw/js-urls.txt',
    'param_urls': 'raw/params.txt',
    'nuclei_leads': 'raw/nuclei.jsonl',
    'exposures': 'raw/nuclei-exposures.jsonl',
    'new_hosts': 'delta/new-subs.txt',
    'new_endpoints': 'delta/new-endpoints.txt',
}.items()}
pathlib.Path('surface.json').write_text(
    json.dumps({'summary': summary, 'hosts': hosts}, indent=2))
print('     surface.json:', ', '.join(f'{k}={v}' for k, v in summary.items() if v))
PY

printf '\n     next: bbhunt js %s   bbhunt api %s   (deeper surface, gated + traced)\n' \
  "$(basename "$R")" "$(basename "$R")"
