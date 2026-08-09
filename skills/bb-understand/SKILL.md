---
name: bb-understand
description: Build a working model of a target application before testing it — its business purpose, roles and permission model, object ownership, value flows, state machines, auth mechanism, and tech stack — and write it to app-model.md. Applies to bug bounty targets and to contracted pentest clients, where the client can simply hand you the roles matrix, architecture, and source. Use this skill after recon and before any testing, whenever the user has a target they haven't tested yet, asks what an application does or how it works, asks where to start on a program, or is about to test something they can't yet describe in business terms. Also use it when a finding turns out to be intended behaviour, which means the model was wrong.
---

# Understand the application

Testing an application you don't understand produces two things: scanner-grade findings that everyone else already reported, and false positives where you flagged a feature. Both waste your time and the program's.

The bugs that pay are the ones that require knowing what the app is *for*. Nobody's scanner finds that you can refund an order twice, or that a viewer-role user can advance a workflow, because those aren't malformed requests — they're perfectly valid requests that shouldn't have been allowed. Finding them requires a model of the application in your head first.

This phase is cheap, it's almost entirely passive, and skipping it is the most common reason a hunter's output looks like everyone else's.

The deliverable is `app-model.md`. Write it as you go, using `references/app-model-template.md`. It feeds directly into test planning — every section maps to a class of bug.

## Where the answers are

Work outward from the cheapest sources. Most of this is reading, not probing.

**The product's own documentation.** Help centre, developer portal, API reference, changelog, pricing page, onboarding guides, admin manuals. This is the highest-value source and the most skipped. The pricing page tells you the role tiers. The changelog tells you what shipped recently, which is where the fresh bugs are. The API reference tells you every endpoint and every parameter, including the ones the UI never calls.

**The app itself, used normally.** Sign up. Complete onboarding. Create objects. Invite a teammate. Upgrade a plan. Run through the flows as an actual user with the proxy on. You are building the object model and the state machines by using them, and you're capturing the traffic while you do it.

**The client-side code.** Bundled JS holds routes the UI doesn't link, feature flags, role names, API paths, and sometimes comments. Look for source maps — `.js.map` files reconstruct the original source. Note that this is reading what the server sent you; it isn't an attack, and it's usually the fastest route to the full endpoint list.

**Public traces.** GitHub for the company's org and for their SDKs, npm and PyPI packages, Postman collections, job listings naming the stack, engineering blog posts, conference talks, mobile app bundles. Job listings are underrated — "experience with Rails, Sidekiq, and Stripe Connect" tells you a lot.

**The program page.** Known issues, accepted risks, out-of-scope classes, and any hints about which areas they care about. Reading this before testing saves you from writing up something they've explicitly said they don't want.

**On a contracted pentest, ask the client directly.** This is the large advantage over bounty work and it's routinely underused. A client will usually hand over an architecture diagram, the permission model, API specs, test accounts at every role tier, and often source code — all of which take days to reconstruct from outside and are simply *given* if you ask in the kickoff. Ask for: the roles matrix, the data model, what they consider their crown jewels, which flows carry money or regulated data, what they've had tested before, and what worries them. That last question is the highest-yield thing you can ask, because the engineer who answers it usually already knows where the soft spot is.

With source access the model stops being inference. Read the authorization middleware, the route table, and the ORM queries behind the endpoints that matter, and the roles table in `app-model.md` becomes ground truth rather than a guess.

## What to establish

Each of these predicts a bug class. Write down what you find and, just as importantly, what you couldn't determine.

### Purpose and value

What does the application do, in one paragraph, in the words a customer would use? Then: what of value moves through it — money, credits, quotas, reputation, content, access to other people? Wherever value moves, someone can try to move it the wrong direction.

### Roles and the permission model

Enumerate every role the app defines and what each is documented to be able to do. Owner, admin, member, billing, viewer, guest, API-only, support-impersonator. Get this from the docs and the invite UI, not from guessing.

**This is the reference against which access control is judged.** Without it you cannot tell a broken permission from a documented one, and you will report features. Note explicitly where the docs are silent — undocumented boundaries are where the bugs cluster, because nobody specified them and so nobody implemented them.

### The object model and ownership

What entities exist — document, order, project, invoice, API key, webhook, comment — and for each: who owns it, who else can see it, how is it identified, and can it be shared? Identifier format matters (sequential, UUID, slug, composite) but ownership matters more.

This is the input to the access control matrix in `bb-test`. Every object type is a row.

### Tenancy

Single-user, teams, or full multi-tenant organizations? Can one user belong to several tenants? How does the server decide which tenant a request belongs to — a path segment, a subdomain, a header, a claim in the token, or a value in the session? If it's anything the client sends, that's the first thing to look at.

### Authentication mechanism

Session cookies, JWT, OAuth, SAML, magic link, API keys, mobile tokens? Is there MFA, SSO, an impersonation feature for support staff? How do password reset, email change, and invitation acceptance work end to end?

Each mechanism has its own well-documented failure modes and its own checklist. Identify which one you're facing before you start.

### State machines

Any multi-step flow: checkout, onboarding, KYC, approval, publishing, refunds, subscription lifecycle, invitations. Draw the states and the legal transitions.

These are where business logic bugs live, and they're invisible to automation because every individual request is well-formed. You can only find them if you know what the intended sequence is.

**While you're in the docs, extract the business rules as a list.** Every rule the documentation states is a testable assertion someone had to implement: "a refund can only be issued once," "only the owner can transfer billing," "trials are limited to three projects." The gap between the sentence and the implementation is where logic bugs live, and this list becomes the test plan for the highest-value category in `bb-test`. Record where each rule is documented — a report that cites the intended rule gets accepted; one that just shows a sequence of 200 responses reads like normal usage.

### Trust boundaries and integrations

Where does user-controlled input cross into something privileged — a server-side fetch, a template render, a file parse, a database query, a shell call, a request to a third party? Where does the app talk to external services: payment processors, webhooks, OAuth providers, storage, email, analytics, AI/LLM features?

Note anything that takes a URL from the user. Note anything that renders user content. Note anything that accepts a file.

### Tech stack

Framework, language, server, database, hosting, CDN/WAF, API style (REST, GraphQL, gRPC, tRPC). Versions where visible. The stack determines which classes are even plausible — template injection depends on the template engine, deserialization on the language, and a GraphQL endpoint opens a whole area a REST app doesn't have.

## Coverage check

Before moving to `bb-test`, confirm you can answer these without looking anything up:

- What does this app do and who pays for it?
- What are the roles, and what is each supposed to be able to do?
- What objects exist and who owns them?
- How does the server know who I am, and which tenant I'm in?
- What are the multi-step flows and their legal transitions?
- Where does my input reach something privileged?

Any of these you can't answer is a gap in your model, and a gap in the model becomes a blind spot in the testing. Say which ones are unresolved rather than papering over them — "I could not determine how tenant is resolved" is a useful line in `app-model.md` and a good first thing to investigate.

## Staying passive

This phase is reading and normal use. You're browsing documentation, using the product as a customer, and reading code the server already sent you. Scope rules and rate limits still apply to anything that touches the target, and normal use means normal use — don't fuzz, don't enumerate, don't automate. Probing starts in `bb-test`.

If the app requires an account to explore, register properly. If the program supplies test accounts, use those. Set up the accounts you'll need for authenticated testing now — at least two — so the next phase isn't blocked.

## Handing off

Output `app-model.md` plus a short prioritized list: given this model, which OWASP categories and bug classes are most likely to be productive here, and why. A payments app with a refund flow and three roles points somewhere very different from a stateless public API.

Then hand to `bb-test`, which uses the model to build its access control matrix and its coverage plan.

## Anti-patterns

- Starting to test because recon produced a long endpoint list. A list of endpoints is not a model.
- Guessing the permission model instead of reading the docs. Every "vulnerability" that turns out to be documented behaviour comes from here.
- Skipping the state machines because they're slow to map. They're slow for everyone, which is exactly why the bugs are still there.
- Recording only what you found. Record what you couldn't determine too — that list is your research queue.
