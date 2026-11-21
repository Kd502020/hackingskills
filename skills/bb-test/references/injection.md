# Injection — SQLi, NoSQLi, command injection, SSTI, XXE, SSRF

Proof standard throughout: the smallest harmless action that demonstrates control, exactly as in `references/proof-standards.md`. Nothing here authorizes anything beyond it.

## SQL injection

- **Differential testing first**: send a boolean-true and boolean-false variant of the same payload (`' AND '1'='1` vs `' AND '1'='2`) and diff the response — length, status, timing. A difference confirms injection without needing data extraction yet.
- **Time-based as the fallback** when the response is otherwise identical regardless of payload, used only when boolean/error-based signals are inconclusive — timing-based testing is noisier and slower, don't default to it.
- **Minimum proof**: one single-value read (`SELECT version()`, `SELECT current_user()`) — not a full dump.
- **WAF'd SQLi**: route through `bb-operate/references/bypass-techniques.md`'s sqlmap tamper-script section rather than hand-rolling encoding.

## NoSQL injection

- MongoDB-style: operator injection via JSON bodies (`{"username": {"$ne": null}, "password": {"$ne": null}}`) to bypass a login check that builds a query directly from client-supplied JSON.
- Check both JSON body parameters and query-string parameters parsed into objects — some frameworks parse `?username[$ne]=1` into the same operator-injectable structure.

## Command injection

- Look for parameters that plausibly get passed to a shell or subprocess (filenames, hostnames for a "ping this host" feature, image-conversion parameters, export/report-generation features).
- Test with command separators appropriate to the likely OS (`;`, `|`, `&&`, `` ` ``, `$()`) using the OOB channel (`bbhunt oob <eng> start` / `payload --tag`) as proof rather than a visible command whose output might be suppressed — a DNS or HTTP callback firing confirms execution even when stdout isn't reflected.

## SSTI (server-side template injection)

- Fingerprint the template engine first with a benign math expression (`{{7*7}}`, `${7*7}`, `#{7*7}` depending on syntax) — a `49` in the response confirms the engine evaluates expressions, before attempting any RCE payload specific to that engine (Jinja2, Twig, FreeMarker, Velocity each have different RCE gadget syntax).
- Jinja2/Flask is the most commonly seen in modern stacks; cross-reference `framework-quickwins.md` for the Flask-specific chain once SSTI is confirmed.

## XXE (XML external entity)

- Any endpoint that accepts raw XML (SOAP APIs, file uploads that parse XML internally — SVG, DOCX, some config-import features) is a candidate.
- Minimum proof: an OOB callback via an external entity declaration, or a read of a known-safe local file (`/etc/hostname`) rather than anything sensitive.
- Many modern XML parsers disable external entities by default — a quick fingerprint of the parser/library (from error messages or tech-stack detection) before investing time saves a dead-end chase.

## SSRF

- Candidate parameters: anything that causes the server to fetch a URL on the client's behalf — webhooks, "import from URL" features, PDF/screenshot generation of a URL, image proxies, link-preview generators.
- **Minimum proof, cloud targets**: one fetch of the cloud metadata endpoint's instance-identity field (e.g. `http://169.254.169.254/latest/meta-data/` on AWS, or the equivalent for GCP/Azure) — confirms the fetch reached internal infrastructure without pulling and exfiltrating actual credentials, which `proof-standards.md`'s absolute stops rule out doing further with anyway.
- **Blind SSRF**: use the OOB channel the same way as command injection — one tag per candidate.
- Check for SSRF filter bypasses the same way as WAF bypasses: DNS rebinding, IP-format tricks (decimal/octal representation, `0177.0.0.1` instead of `127.0.0.1`), redirect chains (the server fetches an attacker-controlled URL that 302s to the internal target, bypassing a naive scheme/host allowlist that only checks the initial URL).
