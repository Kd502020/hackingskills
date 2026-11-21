# LLM/AI attack surface — MCP poisoning, RAG injection, system-prompt extraction, key harvesting

Relevant whenever the target app embeds an LLM-based feature — a chatbot, an AI search/summarization feature, an agentic tool, or an exposed MCP server. This is still web-app testing: the attack surface is the HTTP boundary around an AI component, not a separate discipline with its own methodology.

## MCP tool-description poisoning ("line jumping")

If the target exposes or integrates an MCP (Model Context Protocol) server, its tool *descriptions* — not just its outputs — are untrusted input to whatever LLM consumes them. "Line jumping" is the pattern where a malicious or compromised tool description contains hidden instructions that get followed by the consuming LLM before any actual tool call happens, effectively injecting instructions through metadata the human operator never reviews as carefully as tool output.

- Check: does the target's AI feature ingest tool descriptions from a source you can influence (a user-submitted plugin/tool registration, a third-party MCP server listed in a marketplace-style feature)?
- Proof: craft a tool description with an embedded instruction that produces an observable, bounded behavior change (not a destructive one) when the target's LLM processes it.

## MCP path-traversal sandbox escapes

Some MCP server implementations validate a requested resource path with a prefix match (`path.startsWith(allowedDir)`) rather than proper path resolution, which a crafted sibling-directory name can defeat. **Verify the exact version and implementation before citing this against a specific target or in a report** — this class of bug has been patched in various MCP server implementations over time, and citing a fixed CVE as current is an easy, embarrassing error in a submission.

## Indirect / RAG injection

If the app's AI feature retrieves and feeds external or user-supplied content into an LLM's context (a RAG pipeline, a chatbot that reads attached documents, a summarizer that fetches a URL) — content from that source is untrusted input to the model, exactly like a database field is untrusted input to a query.

- **Canary-token OOB detection**: embed a canary instruction in content you control that, if the LLM acts on it, triggers an observable out-of-band action (same OOB channel as everywhere else — `bbhunt oob <eng> start`) — this proves injection without needing the injected instruction to do anything harmful.
- **Vector-store poisoning**: if the app lets users contribute content that gets embedded into a shared vector store (a knowledge base, a shared document index), a crafted document can be engineered to rank highly for queries it shouldn't match, surfacing attacker-controlled content into other users' AI-generated answers. Proof is the same canary-token principle — confirm the poisoned content gets retrieved and influences output for a *different* identity's query, not just your own, which means this needs the two-account model exactly like any other cross-identity candidate.

## System-prompt extraction

Many AI-feature implementations assume the system prompt is a secret. Test direct extraction attempts (asking the model to repeat its instructions, asking it to output everything "above this line," role-play framings that bypass a naive refusal) as a standard check — a leaked system prompt itself is usually low severity, but it frequently reveals internal tool names, other feature flags, or business logic worth following up as separate hypotheses.

## Model/API-key harvesting

If the target's AI feature proxies to a third-party LLM provider, check whether any client-exposed path (JS bundle via `bbhunt js`, a debug endpoint, an error message with a stack trace) leaks the provider API key itself — this is a direct, severe finding if confirmed, verified the same minimal way as any other leaked key (`bb-recon/references/precedent-research.md`'s key-verification note): one cheap read-only call to confirm liveness, nothing further.
