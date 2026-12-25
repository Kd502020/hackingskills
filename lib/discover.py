#!/usr/bin/env python3
"""Surface discovery the crawler cannot reach: JS internals, hidden paths and
parameters, dangling DNS, and the API description endpoints.

    discover.py js         [--limit N] [--identity anon]
    discover.py content    --url URL [--wordlist F] [--ext php,json] [--limit N]
    discover.py params     --url URL [--identity ID] [--wordlist F]
    discover.py takeover   [--check-http]
    discover.py api        [--identity ID] [--limit N]

Every request goes through req.one_request, which means each one is gated
against scope.yaml, throttled on the engagement's shared rate lock, carries the
identifying header, and lands in the trace. That is the reason these are
implemented here rather than as shell-outs to ffuf and arjun: a second request
path is a second rate limit, a second scope decision, and a hole in the trace.
Shell out to those tools when you want their speed and know the cost; use these
when the run is unattended and the trace has to be complete.

Two things this deliberately does not do. It does not claim a dangling resource
— detecting the dangle is the finding, registering the bucket is someone else's
infrastructure and a Tier 3 decision. And it does not print secrets it finds:
the match goes to .secrets/ (which the Read tool is denied), and what you see
is a fingerprint good enough to act on.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import string
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from net import Guard, ScopeError  # noqa: E402
from req import one_request  # noqa: E402

SHARE = Path(os.environ.get("BBHUNT_SHARE", Path.home() / ".bbhunt"))


def c(text: str, colour: str) -> str:
    if not sys.stdout.isatty():
        return text
    codes = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "grey": 90}
    return f"\033[{codes.get(colour, 0)}m{text}\033[0m"


def say(msg: str) -> None:
    print(c(f"\n▸ {msg}", "blue"))


def rand(n: int = 12) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def candidate(g: Guard, kind: str, detail: dict) -> None:
    """Append to candidates.jsonl. Unverified by definition — bb-verify decides."""
    rec = {"kind": kind, "source": "discover", **detail}
    with (g.root / "candidates.jsonl").open("a") as f:
        f.write(json.dumps(rec, default=str) + "\n")


# ------------------------------------------------------------------ JS

# Endpoints. Deliberately close to LinkFinder's: quoted strings that look like
# a path, a URL, or an API-ish bare word with an extension.
JS_ENDPOINT = re.compile(r"""
  (?:"|'|`)
  (
    (?:https?://[\w\-.:]+)?          # optional origin
    /[\w\-./{}$:%]{2,180}            # a path, template placeholders allowed
    (?:\?[\w\-=&.{}$%]{0,120})?      # optional query
  )
  (?:"|'|`)
""", re.X)

# Secrets. Prefixed, high-confidence forms only — a generic "32 hex chars"
# rule finds every CSS hash in the bundle and buries the two that matter.
SECRETS = [
    ("aws-access-key",     re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b")),
    ("google-api-key",     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("github-token",       re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,})\b")),
    ("github-pat",         re.compile(r"\b(github_pat_[0-9A-Za-z_]{60,})\b")),
    ("slack-token",        re.compile(r"\b(xox[abposr]-[0-9A-Za-z\-]{10,})\b")),
    ("slack-webhook",      re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/+]{40,})")),
    ("stripe-secret",      re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")),
    ("square-token",       re.compile(r"\b(sq0(?:atp|csp)-[0-9A-Za-z_\-]{20,})\b")),
    ("twilio-sid",         re.compile(r"\b(AC[0-9a-fA-F]{32})\b")),
    ("sendgrid-key",       re.compile(r"\b(SG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})\b")),
    ("mailgun-key",        re.compile(r"\b(key-[0-9a-f]{32})\b")),
    ("npm-token",          re.compile(r"\b(npm_[0-9A-Za-z]{36})\b")),
    ("openai-key",         re.compile(r"\b(sk-(?:proj-)?[0-9A-Za-z_\-]{32,})\b")),
    ("private-key",        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("jwt",                re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
    ("firebase-db",        re.compile(r"(https://[a-z0-9\-]+\.firebaseio\.com)")),
    ("gcp-service-account", re.compile(r'("type"\s*:\s*"service_account")')),
    ("algolia-admin-key",  re.compile(r"(?i)algolia[_\-]?admin[_\-]?key\W{1,4}([0-9a-f]{32})")),
    ("basic-auth-url",     re.compile(r"(https?://[^\s:@/]{3,}:[^\s:@/]{3,}@[\w\-.]+)")),
    ("assigned-secret",    re.compile(
        r"(?i)\b(?:api[_\-]?key|apikey|secret|passwd|password|token|auth[_\-]?token|"
        r"access[_\-]?token|client[_\-]?secret|private[_\-]?key)\b\s*[:=]\s*"
        r"[\"']([A-Za-z0-9_\-+/=.]{16,})[\"']")),
]

# Values that match the shapes above and mean nothing.
SECRET_NOISE = re.compile(
    r"(?i)^(?:process\.env|import\.meta|undefined|null|true|false|xxx+|"
    r"your[_\-]?(?:api)?[_\-]?key|placeholder|example|changeme|redacted|"
    r"\$\{.*\}|<.*>|\{\{.*\}\})", re.S)


def fingerprint(value: str) -> str:
    """Enough to recognise the secret again, not enough to use it."""
    import hashlib
    h = hashlib.sha256(value.encode()).hexdigest()[:8]
    head = value[:4]
    return f"{head}…({len(value)}b, sha256:{h})"


def cmd_js(g: Guard, a) -> int:
    urls = set()
    for name in ("endpoints.txt", "all-urls.txt", "live-urls.txt",
                 "historical-urls.txt", "js-urls.txt"):
        p = g.root / "raw" / name
        if p.exists():
            for ln in p.read_text(errors="replace").splitlines():
                ln = ln.strip()
                if ln.endswith(".js") or ".js?" in ln or ln.endswith(".mjs"):
                    urls.add(ln)
    if not urls:
        print(c("  no .js URLs in raw/ — run `bbhunt recon` first, or "
                "`bbhunt browse <eng> routes /` to make the SPA load its bundles",
                "yellow"))
        return 0

    ordered = sorted(urls)[: a.limit]
    say(f"fetching {len(ordered)} JS file(s) of {len(urls)} known")

    eps: set[str] = set()
    hits: list[dict] = []
    for i, url in enumerate(ordered, 1):
        try:
            code, _hdrs, body, saved = one_request(g, a.identity, [], url)
        except ScopeError as ex:
            print(c(f"  ✗ {ex}", "red"))
            continue
        if not code.startswith("2") or not body:
            continue
        print(f"  {i:3}/{len(ordered)}  {code}  {len(body):>8}b  {url[:96]}")

        for m in JS_ENDPOINT.finditer(body):
            e = m.group(1)
            # A path that is really a MIME type, a version range, or a date.
            if re.fullmatch(r"/\d[\d./]*", e) or e.startswith("//") and " " in e:
                continue
            eps.add(e)

        for kind, rx in SECRETS:
            for m in rx.finditer(body):
                val = m.group(1)
                if SECRET_NOISE.match(val):
                    continue
                hits.append({"kind": kind, "value": val, "url": url,
                             "context": body[max(0, m.start() - 60):m.end() + 40]
                                            .replace("\n", " ")})

    raw = g.root / "raw"
    (raw / "js-endpoints.txt").write_text("\n".join(sorted(eps)) + "\n")
    say(f"{len(eps)} endpoint string(s) → raw/js-endpoints.txt")

    # Paths that look like API surface are worth more than asset references.
    apiish = sorted(e for e in eps
                    if re.search(r"/(api|v\d|graphql|rest|internal|admin|auth|"
                                 r"account|user|billing|webhook)/", e, re.I))
    if apiish:
        (raw / "js-api-paths.txt").write_text("\n".join(apiish) + "\n")
        print(f"     of which API-shaped: {len(apiish)} → raw/js-api-paths.txt")
        for e in apiish[:15]:
            print(c(f"       {e}", "grey"))

    if hits:
        # Full values to .secrets/ — the Read tool is denied there, so the
        # transcript cannot leak what the target leaked.
        secrets_f = g.root / ".secrets" / "js-secrets.jsonl"
        with secrets_f.open("a") as f:
            for h in hits:
                f.write(json.dumps(h) + "\n")
        secrets_f.chmod(0o600)

        say(c(f"{len(hits)} possible secret(s) — full values in "
              f".secrets/js-secrets.jsonl (not readable from the transcript)",
              "yellow"))
        seen = set()
        for h in hits:
            key = (h["kind"], h["value"])
            if key in seen:
                continue
            seen.add(key)
            print(f"  {c(h['kind'], 'yellow'):28} {fingerprint(h['value'])}")
            print(c(f"       {h['url'][:100]}", "grey"))
            candidate(g, "leaked-secret", {
                "secret_kind": h["kind"], "url": h["url"],
                "fingerprint": fingerprint(h["value"]),
                "note": "unverified — check whether the key is live and what it "
                        "authorizes before reporting; many client-side keys are "
                        "public by design (e.g. Firebase web config, Stripe pk_)"})
        print(c("\n  A key in a bundle is not automatically a finding. Establish "
                "what it authorizes\n  before it goes in a report — publishable "
                "client keys are the most common false positive here.", "grey"))
    else:
        say("no secrets matched")
    return 0


# -------------------------------------------------------------- content

DEFAULT_WORDLISTS = [
    SHARE / "SecLists/Discovery/Web-Content/raft-small-words.txt",
    SHARE / "SecLists/Discovery/Web-Content/common.txt",
    SHARE / "SecLists/Discovery/Web-Content/directory-list-2.3-small.txt",
]


def baseline(g: Guard, identity: str, base: str, ext: str = "") -> tuple[str, int, str]:
    """What a definite miss looks like here.

    Soft 404s are the whole problem: a target that answers 200 with a SPA shell
    for every unknown path turns a wordlist into 4000 false positives. Ask for
    something that cannot exist and record the answer, then compare against it.
    """
    probe = urljoin(base, f"{rand(16)}{ext}")
    code, _h, body, _s = one_request(g, identity, [], probe)
    return code, len(body), body[:200]


def cmd_content(g: Guard, a) -> int:
    base = a.url if a.url.endswith("/") else a.url + "/"
    g.gate(base)

    wl = Path(a.wordlist) if a.wordlist else next(
        (w for w in DEFAULT_WORDLISTS if w.exists()), None)
    if not wl or not wl.exists():
        print(c(f"✗ no wordlist. Install SecLists (./install.sh) or pass "
                f"--wordlist. Looked in {SHARE}/SecLists/Discovery/Web-Content/",
                "red"))
        return 1

    words = [w.strip() for w in wl.read_text(errors="replace").splitlines()
             if w.strip() and not w.startswith("#")][: a.limit]
    exts = [""] + [("." + e.lstrip(".")) for e in a.ext.split(",") if e] if a.ext else [""]

    say(f"content discovery on {base}")
    print(f"  wordlist: {wl.name}  words: {len(words)}  extensions: {exts}")
    print(c(f"  rate: {g.eng.rate_limit}/s shared — roughly "
            f"{len(words) * len(exts) / max(1, g.eng.rate_limit) / 60:.0f} min",
            "grey"))

    marks = {}
    for e in exts:
        code, length, snippet = baseline(g, a.identity, base, e)
        marks[e] = (code, length, snippet)
        print(c(f"  baseline{e or ''}: {code}, {length}b", "grey"))

    found = []
    for i, w in enumerate(words, 1):
        for e in exts:
            url = urljoin(base, w + e)
            try:
                code, _h, body, _s = one_request(g, a.identity, [], url)
            except ScopeError as ex:
                print(c(f"  ✗ {ex}", "red"))
                return 66
            bcode, blen, bsnip = marks[e]
            # Same status and near-identical length as a guaranteed miss is a
            # miss, whatever the status code says.
            if code == bcode and abs(len(body) - blen) < 32:
                continue
            if code in ("404", "400") and code != bcode:
                continue
            found.append({"url": url, "status": code, "len": len(body)})
            print(f"  {c('✓', 'green')} {code}  {len(body):>8}b  {url}")
            candidate(g, "content-discovery",
                      {"url": url, "status": code, "len": len(body),
                       "note": f"differs from baseline ({bcode}, {blen}b)"})
        if i % 250 == 0:
            print(c(f"     … {i}/{len(words)}, {len(found)} hits", "grey"))

    out = g.root / "raw" / "content-discovery.jsonl"
    with out.open("a") as f:
        for h in found:
            f.write(json.dumps(h) + "\n")
    say(f"{len(found)} path(s) differing from baseline → raw/content-discovery.jsonl")
    return 0


# --------------------------------------------------------------- params

PARAM_SEEDS = [
    "id", "user", "user_id", "userId", "uid", "account", "account_id", "org",
    "org_id", "tenant", "tenant_id", "customer", "customer_id", "email",
    "role", "admin", "is_admin", "debug", "test", "preview", "draft",
    "internal", "callback", "redirect", "redirect_uri", "return", "returnTo",
    "next", "url", "uri", "path", "file", "filename", "template", "page",
    "include", "src", "dest", "target", "domain", "host", "proxy", "fetch",
    "format", "type", "view", "mode", "action", "cmd", "query", "q", "search",
    "filter", "sort", "order", "fields", "expand", "include_fields", "limit",
    "offset", "page_size", "per_page", "cursor", "token", "key", "api_key",
    "access_token", "session", "sig", "signature", "hash", "state", "nonce",
    "amount", "price", "currency", "quantity", "discount", "coupon", "status",
    "enabled", "active", "verified", "confirmed", "force", "override", "raw",
]


def cmd_params(g: Guard, a) -> int:
    g.gate(a.url)
    words = PARAM_SEEDS
    if a.wordlist and Path(a.wordlist).exists():
        words = [w.strip() for w in Path(a.wordlist).read_text().splitlines()
                 if w.strip()][: a.limit]

    say(f"hidden parameter discovery on {a.url}")
    print(f"  candidates: {len(words)}   identity: {a.identity}")

    parts = urlsplit(a.url)
    canary = rand(10)

    def probe(names: list[str]) -> tuple[str, str]:
        q = "&".join(f"{n}={canary}" for n in names)
        sep = "&" if parts.query else ""
        url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                          parts.query + sep + q, ""))
        code, _h, body, _s = one_request(g, a.identity, [], url)
        return code, body

    base_code, base_body = probe([f"z{rand(6)}"])
    base_len = len(base_body)
    print(c(f"  baseline: {base_code}, {base_len}b", "grey"))

    # Batch, then bisect the batches that move. Same idea as arjun: 200 names
    # cost ~20 requests instead of 200 when nothing is there.
    def bisect(names: list[str]) -> list[str]:
        if not names:
            return []
        code, body = probe(names)
        moved = (code != base_code) or (abs(len(body) - base_len) > 24) \
            or (canary in body and canary not in base_body)
        if not moved:
            return []
        if len(names) == 1:
            return names
        mid = len(names) // 2
        return bisect(names[:mid]) + bisect(names[mid:])

    hits: list[str] = []
    for i in range(0, len(words), 20):
        batch = words[i:i + 20]
        for name in bisect(batch):
            reflected = canary in probe([name])[1]
            hits.append(name)
            tag = "reflected" if reflected else "changes response"
            print(f"  {c('✓', 'green')} {name:22} {tag}")
            candidate(g, "hidden-parameter",
                      {"url": a.url, "param": name, "signal": tag,
                       "identity": a.identity,
                       "note": "parameter is read by the handler; test it for "
                               "the class its name suggests"})

    say(f"{len(hits)} parameter(s) the handler reacts to")
    if hits:
        print(c("  Next: these are inputs nobody documented. Weight them for "
                "IDOR, SSRF,\n  mass assignment and debug-flag exposure before "
                "generic injection.", "grey"))
    return 0


# ------------------------------------------------------------- takeover

# service -> (cname fragment, response fingerprint that means "unclaimed")
TAKEOVER = [
    ("github-pages",   "github.io",             "There isn't a GitHub Pages site here"),
    ("heroku",         "herokudns.com",         "No such app"),
    ("heroku",         "herokuapp.com",         "No such app"),
    ("aws-s3",         "s3.amazonaws.com",      "NoSuchBucket"),
    ("aws-s3",         "s3-website",            "NoSuchBucket"),
    ("cloudfront",     "cloudfront.net",        "ERROR: The request could not be satisfied"),
    ("azure",          "azurewebsites.net",     "404 Web Site not found"),
    ("azure-cloudapp", "cloudapp.azure.com",    "404 Web Site not found"),
    ("azure-trafficmgr", "trafficmanager.net",  "404 Web Site not found"),
    ("fastly",         "fastly.net",            "Fastly error: unknown domain"),
    ("shopify",        "myshopify.com",         "Sorry, this shop is currently unavailable"),
    ("tumblr",         "domains.tumblr.com",    "Whatever you were looking for doesn't currently exist"),
    ("wordpress",      "wordpress.com",         "Do you want to register"),
    ("ghost",          "ghost.io",              "Domain error"),
    ("zendesk",        "zendesk.com",           "Help Center Closed"),
    ("helpscout",      "helpscoutdocs.com",     "No settings were found for this company"),
    ("statuspage",     "statuspage.io",         "You are being redirected"),
    ("surge",          "surge.sh",              "project not found"),
    ("bitbucket",      "bitbucket.io",          "Repository not found"),
    ("netlify",        "netlify.app",           "Not Found - Request ID"),
    ("readme",         "readme.io",             "Project doesnt exist"),
    ("uservoice",      "uservoice.com",         "This UserVoice subdomain is currently available"),
    ("pantheon",       "pantheonsite.io",       "The gods are wise"),
    ("unbounce",       "unbouncepages.com",     "The requested URL was not found on this server"),
    ("webflow",        "proxy.webflow.com",     "The page you are looking for doesn't exist"),
    ("intercom",       "custom.intercom.help",  "This page is reserved for artistic dogs"),
    ("wufoo",          "wufoo.com",             "Profile not found"),
    ("agilecrm",       "agilecrm.com",          "Sorry, this page is no longer available"),
    ("launchrock",     "launchrock.com",        "It looks like you may have taken a wrong turn"),
    ("kajabi",         "endpoint.mykajabi.com", "The page you were looking for doesn't exist"),
    ("tilda",          "tilda.ws",              "Please renew your subscription"),
    ("smugmug",        "domains.smugmug.com",   "page not found"),
    ("bigcartel",      "bigcartel.com",         "<h1>Oops! We couldn&#8217;t find that page"),
    ("feedpress",      "redirect.feedpress.me", "The feed has not been found"),
    ("ngrok",          "ngrok.io",              "Tunnel .* not found"),
]


def cmd_takeover(g: Guard, a) -> int:
    src = g.root / "raw" / "cnames.txt"
    if not src.exists():
        print(c("  no raw/cnames.txt — run `bbhunt recon` first", "yellow"))
        return 0

    # dnsx -cname -resp writes "host [target]" or "host target".
    pairs: list[tuple[str, str]] = []
    for ln in src.read_text(errors="replace").splitlines():
        toks = re.split(r"[\s\[\]]+", ln.strip())
        toks = [t for t in toks if t]
        if len(toks) >= 2:
            pairs.append((toks[0].rstrip("."), toks[-1].rstrip(".").lower()))

    say(f"checking {len(pairs)} CNAME record(s) against {len(TAKEOVER)} services")
    flagged = []
    for host, target in pairs:
        for service, frag, finger in TAKEOVER:
            if frag not in target:
                continue
            rec = {"host": host, "cname": target, "service": service}
            print(f"  {c('!', 'yellow')} {host}  →  {target}  [{service}]")

            if a.check_http:
                for scheme in ("https", "http"):
                    try:
                        code, _h, body, _s = one_request(
                            g, "anon", [], f"{scheme}://{host}/")
                    except ScopeError as ex:
                        print(c(f"      ✗ {ex}", "red"))
                        break
                    if re.search(finger, body, re.I):
                        rec["confirmed_fingerprint"] = finger
                        rec["status"] = code
                        print(c(f"      ✓ unclaimed-service fingerprint present "
                                f"({scheme}, {code})", "green"))
                        break
                    rec["status"] = code
            flagged.append(rec)
            candidate(g, "dangling-cname", {
                **rec,
                "note": "DO NOT register the resource. Report the dangle: the "
                        "CNAME, the service, and the unclaimed fingerprint are "
                        "the proof. Claiming it is someone else's "
                        "infrastructure and a Tier 3 decision."})
            break

    out = g.root / "raw" / "takeover.jsonl"
    if flagged:
        with out.open("w") as f:
            for r in flagged:
                f.write(json.dumps(r) + "\n")
    confirmed = [r for r in flagged if "confirmed_fingerprint" in r]
    say(f"{len(flagged)} CNAME(s) pointing at takeover-prone services, "
        f"{len(confirmed)} with an unclaimed fingerprint")
    if flagged and not a.check_http:
        print(c("  re-run with --check-http to fetch each host and look for the "
                "service's\n  'this is unclaimed' page — a CNAME alone is not a "
                "finding.", "grey"))
    if confirmed:
        print(c("\n  Report the dangle. Do not register the resource.", "yellow"))
    return 0


# ------------------------------------------------------------------ api

API_PATHS = [
    "/swagger.json", "/swagger/v1/swagger.json", "/swagger-ui.html",
    "/swagger/index.html", "/openapi.json", "/openapi.yaml", "/api-docs",
    "/api/swagger.json", "/api/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/api/v1/swagger.json", "/docs", "/redoc", "/api/docs", "/api/schema",
    "/graphql", "/api/graphql", "/v1/graphql", "/graphiql", "/altair",
    "/playground", "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server", "/.well-known/security.txt",
    "/.well-known/assetlinks.json", "/.well-known/apple-app-site-association",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/mappings",
    "/manage/health", "/metrics", "/debug/vars", "/_status", "/status",
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
]

INTROSPECT = ('{"query":"query{__schema{queryType{name} mutationType{name} '
              'types{name kind}}}"}')


def cmd_api(g: Guard, a) -> int:
    hosts_f = g.root / "raw" / "live-urls.txt"
    if not hosts_f.exists():
        print(c("  no raw/live-urls.txt — run `bbhunt recon` first", "yellow"))
        return 0
    hosts = [h.strip() for h in hosts_f.read_text().splitlines() if h.strip()][: a.limit]

    say(f"API description surface across {len(hosts)} host(s), "
        f"{len(API_PATHS)} path(s) each")
    found = []
    for host in hosts:
        origin = host.rstrip("/")

        # Same calibration as content discovery, and needed for the same
        # reason: a SPA that answers 200 with one shell for everything reports
        # all 40 paths as present. Ask for something that cannot exist first.
        try:
            bcode, _bh, bbody, _bs = one_request(
                g, a.identity, [], f"{origin}/{rand(16)}")
            blen, bhead = len(bbody), bbody[:80]
        except ScopeError:
            continue
        if bcode.startswith("2"):
            print(c(f"  {origin}: soft-404 ({bcode}, {blen}b) — comparing "
                    f"against it rather than trusting the status", "grey"))

        for path in API_PATHS:
            url = origin + path
            try:
                code, hdrs, body, _s = one_request(g, a.identity, [], url)
            except ScopeError:
                continue
            if not code.startswith("2") or len(body) < 24:
                continue
            # Match on the opening bytes, not the length. A soft-404 shell is
            # byte-identical every time; a real document differs from the first
            # character. Comparing lengths instead drops a small JSON schema
            # whenever the shell happens to be a similar size.
            if code == bcode and body[:80] == bhead:
                continue  # indistinguishable from a path that does not exist

            kind = None
            low = body[:4000].lower()
            if '"swagger"' in low or '"openapi"' in low:
                kind = "openapi"
            elif "graphiql" in low or "playground" in low:
                kind = "graphql-ide"
            elif '"_links"' in low and "actuator" in path:
                kind = "actuator"
            elif "jwks_uri" in low or "authorization_endpoint" in low:
                kind = "oauth-metadata"
            elif path in ("/robots.txt", "/sitemap.xml", "/security.txt"):
                kind = "meta"
            elif "text/html" in hdrs.lower() and path not in ("/graphql",):
                continue  # a SPA shell answering everything
            else:
                kind = "response"

            print(f"  {c('✓', 'green')} {code}  {kind:16} {url}")
            rec = {"url": url, "status": code, "kind": kind, "len": len(body)}
            found.append(rec)
            candidate(g, "api-surface", {**rec, "identity": a.identity})

        # GraphQL introspection is a POST, and it is the single highest-value
        # request in this whole function: a schema is the app model, free.
        for path in ("/graphql", "/api/graphql", "/v1/graphql", "/query"):
            url = origin + path
            try:
                code, _h, body, _s = one_request(
                    g, a.identity,
                    ["-X", "POST", "-H", "Content-Type: application/json",
                     "-d", INTROSPECT], url)
            except ScopeError:
                continue
            if "__schema" in body and '"data"' in body:
                out = g.root / "raw" / f"graphql-schema-{urlsplit(origin).netloc}.json"
                out.write_text(body)
                print(f"  {c('✓✓', 'green')} introspection ENABLED  {url}")
                print(c(f"       schema → {out.relative_to(g.root)}", "grey"))
                found.append({"url": url, "kind": "graphql-introspection",
                              "status": code})
                candidate(g, "graphql-introspection", {
                    "url": url, "schema_file": str(out.relative_to(g.root)),
                    "note": "introspection open. Enumerate mutations first — "
                            "they are the state changes, and the authorization "
                            "gap is usually in one of them, not in the queries."})
                break

    if found:
        with (g.root / "raw" / "api-surface.jsonl").open("a") as f:
            for r in found:
                f.write(json.dumps(r) + "\n")
    say(f"{len(found)} API surface hit(s) → raw/api-surface.jsonl")
    return 0


# ----------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(prog="discover.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    js = sub.add_parser("js", help="fetch JS bundles, extract endpoints and secrets")
    js.add_argument("--limit", type=int, default=120)
    js.add_argument("--identity", default="anon")
    js.set_defaults(fn=cmd_js)

    ct = sub.add_parser("content", help="wordlist path discovery, baseline-calibrated")
    ct.add_argument("--url", required=True)
    ct.add_argument("--wordlist")
    ct.add_argument("--ext", default="", help="comma-separated, e.g. php,json,bak")
    ct.add_argument("--limit", type=int, default=1500)
    ct.add_argument("--identity", default="anon")
    ct.set_defaults(fn=cmd_content)

    pr = sub.add_parser("params", help="find parameters the handler reads but nobody documents")
    pr.add_argument("--url", required=True)
    pr.add_argument("--wordlist")
    pr.add_argument("--limit", type=int, default=400)
    pr.add_argument("--identity", default="anon")
    pr.set_defaults(fn=cmd_params)

    tk = sub.add_parser("takeover", help="dangling CNAMEs against known services")
    tk.add_argument("--check-http", action="store_true",
                    help="also fetch each host and look for the unclaimed page")
    tk.set_defaults(fn=cmd_takeover)

    api = sub.add_parser("api", help="swagger/openapi/graphql/actuator surface")
    api.add_argument("--limit", type=int, default=25)
    api.add_argument("--identity", default="anon")
    api.set_defaults(fn=cmd_api)

    a = ap.parse_args()
    try:
        g = Guard.load(a.engagement)
    except Exception as ex:
        print(c(f"✗ {ex}", "red"), file=sys.stderr)
        return 1
    try:
        return a.fn(g, a)
    except ScopeError as ex:
        # Same exit code as req.py, and a sentence rather than a traceback —
        # this is the expected answer for an out-of-scope target, not a crash.
        print(c(f"✗ {ex}", "red"), file=sys.stderr)
        return 66
    except KeyboardInterrupt:
        print(c("\ninterrupted — partial results are on disk", "yellow"))
        return 130


if __name__ == "__main__":
    sys.exit(main())
