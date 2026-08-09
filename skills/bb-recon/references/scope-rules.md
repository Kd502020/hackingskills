# Scope rules and traps

Read this before writing or editing a `scope.yaml`. Every item here has caused a real out-of-scope incident for someone.

## Precedence

1. An `out_of_scope` match always wins, even against a more specific `in_scope` entry.
2. If nothing in `in_scope` matches, the host is denied. There is no implicit allow.
3. `*.example.com` covers the apex (`example.com`) and any depth of subdomain. If a program genuinely excludes the apex, list it explicitly in `out_of_scope`.

## Wildcard traps

**Third-party SaaS under the wildcard.** A `*.example.com` wildcard will pull in `support.example.com` pointing at Zendesk, `status.example.com` at Statuspage, `mail.example.com` at Google. The program authorized testing of *their* assets; testing a vendor's infrastructure is not covered, and the vendor's own program may prohibit it. Resolve first, check where the CNAME lands, exclude anything that isn't theirs.

**Shared infrastructure.** A subdomain on a shared CDN or hosting IP means your traffic lands on hardware serving other tenants. Anything host-level rather than app-level (port scanning, anything touching the server rather than the app) is off the table there. `cdncheck` flags these.

**Acquisitions.** Programs often list `*.acquired-co.com` after a merger while the asset is still run by the acquired company's team on their own infrastructure. It's in scope on paper. Confirm before doing anything active; when in doubt ask the program.

## Hostname normalization

The filter handles these, but understand why they're there:

| Input | Real host | Trap |
|---|---|---|
| `notexample.com` | `notexample.com` | Naive `endswith("example.com")` matches it |
| `example.com.evil.com` | `example.com.evil.com` | Naive `startswith` or substring matches it |
| `evil.com@example.com` | `example.com` | Userinfo before `@` is not the host |
| `EXAMPLE.COM.` | `example.com` | Case and trailing root dot |
| `xn--exmple-cua.com` | punycode lookalike | Visually identical, different registration — always deny |
| `admin.example.com:8443` | `admin.example.com` | Port isn't part of scope matching |

Never decide scope membership by reading hostnames. Run them through the filter.

## IP addresses

Denied by default. Bare IPs are dangerous for two reasons: the IP may be shared hosting (see above), and an IP that resolves into scope today may be reassigned tomorrow. Only set `allow_bare_ips: true` when the program explicitly lists CIDR ranges, and then list those ranges in `in_scope`.

## Redirect chains

A request to an in-scope host can 302 you somewhere out of scope. With `-follow-redirects` you'll have sent a request to the destination before anyone checked it. Either drop the flag during enumeration, or re-check every redirect destination against the filter before following.

## Rules of engagement beyond hostnames

Scope isn't only about *where*. Check the program page for:

- **Rate limits.** Some state an explicit ceiling. Where they don't, stay low — 5 req/s is polite and rarely a bottleneck for recon.
- **Automated scanning bans.** Some programs prohibit scanners entirely. Passive enumeration is still fine; `nuclei`, `ffuf`, and active crawling are not. Set `active_scanning_allowed: false`.
- **Identifying headers.** Many programs ask for a header or a specific user-agent so their SOC can distinguish researchers from attackers. Send it on every request. It is the single cheapest thing you can do to stay in good standing.
- **Forbidden techniques.** DoS and volumetric testing are out of scope on essentially every program. Social engineering and physical are almost always excluded. Automated account creation often is too.
- **Data handling.** If a PoC touches real user data, most programs require you to stop at proof of access, not extraction. Read one record, screenshot it redacted, stop.

## When scope is ambiguous

Ask the program. Every platform has a way to message the team, and "is X in scope" costs you nothing and buys a written answer you can point at later. Ambiguity resolved in your own favor is the most common way researchers get banned.
