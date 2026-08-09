# Proof standards

Every PoC proves a capability without exercising it. The bug is that the system *let you*; demonstrating that is the finding. Going further isn't better evidence — it's damage, and it converts a valid report into an incident.

This applies identically to bug bounty and to contracted pentest work. A client who signed a statement of work authorized you to find the flaw, not to use it.

## The two rules

**1. Harmless proof only.** The PoC does the smallest observable thing that demonstrates control. `alert(1)`, `whoami`, `mkdir`, a DNS callback, a single `SELECT version()`. Never a shell, never persistence, never exfiltration, never a payload whose side effect outlives the test.

**2. Never delete or modify data you don't own.** The only data you may destroy is data belonging to the test accounts you control or that the client provisioned for you. Everything else — read only, and only enough to prove access.

The second rule has a nuance worth stating precisely, because it's where people get it wrong in good faith. To prove *"user B can delete user A's document"* where A and B are both **your** test accounts, delete it. That's a clean, complete proof and nobody is harmed. To prove the same thing against a real customer's document, you do not delete it — you demonstrate that the delete endpoint accepts your request for their object, using a read, a dry-run, an error-message difference, or a `HEAD`/`OPTIONS` probe, and you say in the report that you stopped short deliberately. A triager respects that. Nobody has ever been penalized for stopping at proof.

## Mark and clean up

Every artifact you create carries a unique marker so the client's blue team can attribute it:

```
poc-<yourhandle>-<date>     e.g. mkdir /tmp/poc-kwame-20260808
```

Then: list every artifact you created in the report, and remove the ones you can. A pentest report with an "artifacts created and removed" section is the mark of someone who's done this professionally. An artifact you *couldn't* remove gets flagged explicitly so the client can.

## Per class

| Class | Harmless proof | Never |
|---|---|---|
| **XSS** | `alert(1)`, `alert(document.domain)`, `console.log` | Stealing real users' cookies, keylogging, anything that fires for someone who isn't you |
| **SQL injection** | `SELECT version()`, `current_user`, `COUNT(*)` on one table, a boolean or timing difference | `DROP`, `UPDATE`, `DELETE`, dumping tables, `sqlmap --dump`, reading credential columns |
| **Command injection / RCE** | `whoami`, `id`, `hostname`, `mkdir /tmp/poc-<marker>`, `sleep 5` | Reverse shells, `curl \| sh`, cron or startup persistence, reading `/etc/shadow` or SSH keys, touching anything outside `/tmp` |
| **SSRF** | Callback to your own OAST/Collaborator domain; for cloud metadata, one request showing the endpoint is reachable | Harvesting IAM credentials, using retrieved credentials for anything, pivoting to internal services beyond proving reachability |
| **Path traversal / LFI** | `/etc/hostname`, a version file, the app's own config filename appearing in an error | `/etc/shadow`, SSH keys, `.env` contents, database credentials, source with secrets in it |
| **XXE** | OOB DNS callback, or reading a benign file like `/etc/hostname` | Internal port scanning at scale, credential files, billion-laughs or any resource-exhaustion variant |
| **Deserialization** | `sleep`, a DNS callback, a marker directory | Full RCE chains, shells, anything persistent |
| **File upload** | A `.txt` containing a unique marker string; if you must prove code execution, the smallest possible file that prints a marker, deleted immediately | Webshells, anything left on disk, anything reachable by another user |
| **IDOR / BAC** | Read one record belonging to your *other* test account and show its distinctive field | Enumerating ranges, reading real customers' records, mass collection |
| **Account takeover** | Take over your own second test account, end to end | Touching any account you weren't given |
| **Race condition** | The minimum concurrency that demonstrates it — usually a handful of parallel requests, against your own resource | High volume, or racing something that affects other users or real money |
| **Subdomain takeover** | Claim it and serve a plain page with your marker and contact details, then release it | Serving content that could deceive a visitor, collecting traffic, keeping it |
| **Open redirect / SSTI** | Redirect to `example.com`; `{{7*7}}` returning `49` | Chaining into a real phishing page; escalating SSTI to RCE beyond the arithmetic proof |
| **CSRF** | A local HTML file that performs a benign state change on your own account | Any request that affects another user |
| **Rate limiting** | Enough requests to show the limit is absent — tens, not thousands | Load that degrades service. This is where "proving" becomes DoS |

## Absolute stops

Regardless of scope, engagement type, or how interesting the path looks:

- **No denial of service, no volumetric testing, no resource exhaustion.** Out of scope on essentially every bounty program and prohibited by essentially every pentest SoW unless it's a dedicated, separately scheduled DoS engagement.
- **No lateral movement past proof of access.** Reaching an internal service proves SSRF. Exploring the internal network is a separate authorization you don't have.
- **No credential use.** Finding credentials is a finding; logging in with them is unauthorized access, even when the flaw that exposed them is in scope.
- **No persistence.** Nothing that survives the session. No accounts created outside a documented registration flow, no scheduled tasks, no uploaded code left in place.
- **No third-party systems.** If the path leads to a vendor's infrastructure, stop and report the pivot as the finding.
- **No real user data.** Not read at scale, not stored, not screenshotted unredacted, not included in a report.

## If you go too far

It happens — a payload does more than expected, a "read" turns out to write, a test account wasn't a test account. The response is the same in both engagement types: **stop, preserve what you know, and disclose immediately.**

For a client, that's the emergency contact in the SoW, same day. For a bounty program, that's the report, and you say what happened plainly. Self-disclosed accidents are handled as accidents. Discovered ones are handled as intrusions, and the difference is entirely whether you spoke first.

## Screenshots and evidence

Redact before it goes in a report: real names, emails, tokens, keys, internal hostnames, IPs, anything belonging to a person who isn't you. Show the *shape* of the data — enough that the reader sees you had access, not enough to constitute a copy of it.

For a pentest client the standard is higher, not lower, because the report often circulates further than you expect — auditors, insurers, boards. Assume every screenshot ends up in a PDF someone forwards.
