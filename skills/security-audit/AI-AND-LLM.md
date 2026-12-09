# AI, LLM, and Agent Hunting
Signals: openai, anthropic, llm, prompt, mcp\b, tool_call, tool_use, toolcall, embedding, langchain, chat\.completions, system_prompt
Path signals: llm, prompt, mcp, agent, openai, anthropic

#### When to use this file

Reach for this file when a language model participates in a trust-sensitive decision: chatbots and assistants, RAG pipelines, persistent agent memory, agent/tool-calling loops, MCP servers and clients, code that builds prompts from untrusted input, or code that consumes model output and acts on it. The important data flow is *untrusted content → model or memory → capability, authority, or sink*.

Use this alongside `ATTACK-CLASSES.md`, not instead of it. Transport, access control, query construction, filesystem use, and output rendering remain ordinary trust boundaries. This file covers the model-specific delegation layer. Split large targets by retrieval, memory, tool dispatch, MCP, and output handling.

## Core discipline (include in every agent prompt for this domain)

```
- Prompt injection alone is not a finding. Require a code-level boundary failure: content reaches another principal's context, invokes authority the requester lacks, discloses data they cannot read, or drives a sink they cannot reach directly.
- Model output, memory, tool descriptions, and MCP responses are untrusted inputs. Point to the code that grants authority, trusts output, writes durable state, or feeds a sink.
- A guardrail prompt is not a security boundary. Count only deterministic checks, resource-scoped authorization, isolation, binding, and constrained credentials.
- State the attacker, affected principal, effective execution identity, resource, exact action, authority used, and observable impact. An intentional direct request to use the requester's existing authority is not a delegation defect merely because a model executes it.
- Authorization and action binding are separate controls. Attacker-controlled content that causes an action under an affected principal's valid authority is an action-binding failure when that principal did not intentionally request or approve the exact action.
- Classify every candidate as `confirmed` only after source evidence and bounded local validation establish the boundary and result. Use `needs_validation` when a required provider, deployment, model, renderer, or identity behavior is not observable locally.
```

## Context, retrieval, and memory attack classes (subagent_type: `general`)
Signals: embedding, vector, retriev, rag, memory, chunk

**Indirect injection through retrieved or ingested content**
An attacker can write a RAG document, indexed page, file, email, issue body, tool response, or metadata that enters a different principal's model context. Trace who can write each source, how retrieval scopes it, whose session consumes it, and what capability is enabled there. Check isolation, resource authorization, and binding to the consuming principal's intent separately. The defect is a missing deterministic control, not persuasive text by itself.

**Cross-session or cross-tenant context bleed**
Conversation history, embeddings, retrieval results, or prompt caches are keyed too broadly. Verify tenant and ACL filters in the query itself and every cache key. A tenant field stored on an object is not enforcement if an alternate query, shared cache, or batch path omits it.

**Persistent memory poisoning**
Attacker-controlled content or model summaries are written into memory that later shapes another task, user, or privileged session. Review who may create, update, merge, and delete memory; its provenance and tenant scope; whether low-trust observations become durable instructions or facts; and whether retrieval distinguishes user preferences from tool policy. Memory intentionally saved by a user and used only for that user's intentional, allowed requests is not a cross-boundary finding.

**Prompt role and provenance confusion**
Prompt assembly lets untrusted text impersonate a system message, prior turn, tool result, policy, or memory record. Look for string concatenation, untyped history, caller-controlled role fields, and serialization round trips that lose source labels. Confirm that the forged provenance changes a deterministic trust decision or reaches a meaningful capability.

## Tool and action attack classes (subagent_type: `general`)
Signals: tool_call, tool_use, function_call, approv, confirm

**Tool-argument injection into a downstream sink**
Model-produced arguments reach SQL, shell, file, URL-fetch, or privileged APIs without handler-side validation. Treat the tool schema as input parsing, then follow each field from decoded call to sink. Structured output narrows shape; it does not establish authorization, safe paths, safe URLs, or query semantics.

**Excessive agency and confused-deputy authority**
The agent uses a service identity or broad credential, while the tool handler does not re-check the requesting principal's permission on the named resource. Verify both the effective identity and whether the caller could perform that exact operation through the normal product interface. A shared credential with enforced per-user query scope is not a defect.

**Action-confirmation and approval binding**
A user approves one described action but execution can use changed arguments, a different resource, a different principal, or a later model turn. An action-binding defect also exists when attacker-controlled content causes a side effect under a victim's valid authority without the victim's intentional request or approval, even if generic authorization permits the victim to perform it. Review whether intent or confirmation binds the normalized tool name, complete argument object, requester, target, amount, expiry, and batch membership. Check retries and resumed sessions: an approval must not authorize a mutated or duplicate side effect.

**Tool-schema and dispatcher disagreement**
The schema accepts aliases, extra fields, duplicate keys, coercions, nested free-form objects, or out-of-range values that the dispatcher or handler interprets differently. Compare schema validation, canonicalization, generated bindings, and handler defaults. Validate again where values become resource selectors or security-relevant options.

**Unbounded delegated action loops**
A bounded request can enqueue repeated spend, send, mutation, or external API work without a per-request budget, per-action authorization, cancellation, or idempotency control. Confirm impact on shared cost, quotas, other users, or durable state. Do not test by exhausting a service; use code-level accounting and a locally bounded loop.

**Streaming and partial-turn early dispatch**
Some agent frameworks start acting on a model's output before it's finished generating, dispatching a tool call, running a command, or feeding an interpreter as soon as a chunk of the response looks complete enough to parse. That means the system can execute on arguments the model hasn't finished writing, arguments a later token changes, or content that a stop, cancel, or safety filter ends up dropping from the final turn entirely. Check whether the dispatcher actually waits for the full, validated turn before it acts, and whether a side effect that's already fired can be stopped once the complete turn doesn't match what was executed. If it's just a live preview with no real action taken, that's not a finding, but if something executes based on content that never makes it into the finalized turn, that is.

## MCP and sub-agent trust classes (subagent_type: `general`)
Signals: mcp, agent, subagent

**Sub-agent and MCP trust inheritance**
A delegated task receives the full session, credentials, memory, or capabilities rather than the least authority required. Check the principal and tenant carried into each call, capability narrowing, credential audience, and whether delegated results are treated as untrusted on return.

**MCP server and tool identity confusion**
Calls or results are routed by attacker-influenceable server names, tool names, request IDs, resource URIs, or model-selected aliases rather than the authenticated connection and outstanding request. Check whether two servers can claim the same tool or resource identity, whether reconnect changes the binding, and whether a response from one server can satisfy another server's pending call.

**MCP metadata and schema as policy**
Tool descriptions, resource metadata, prompts, completion hints, or schemas supplied by an MCP peer are trusted as policy or authorization. These fields can guide the model but cannot grant capability. Find the deterministic allowlist, server identity check, and handler authorization that remain authoritative when metadata conflicts.

## Output and disclosure attack classes (subagent_type: `general`)
Signals: markdown, system_prompt, completion

**Insecure output rendering**
Model output reaches an executing HTML, Markdown, template, URL, or command sink without the sink's required encoding and policy. For browser rendering, verify auto-loaded resources and CSP or sanitization in `CLIENT-SIDE.md`; renderer behavior outside the repository makes the candidate `needs_validation`.

**Sensitive context extraction**
The assembled context contains credentials, another user's data, private source, or policy values that themselves grant access, and user-influenced output exposes them. Read prompt assembly and data-fetch code. Disclosure of generic instructions or behavior that does not cross a data boundary is not a finding.

## More attack classes (subagent_type: `general`)

**Model artifact loading and provenance**
Signals: pickle, torch, checkpoint, safetensors, from_pretrained, huggingface
Look at every load of a model, checkpoint, adapter, tokenizer, or model configuration. The format must not execute code on load, remote custom-code options must be off or isolated, and the artifact must be pinned by digest across download, cache, update, rollback, and offline import.

**Model query access and inference leakage**
Signals: logprob, logit, probabilit, confidence, predict_proba, fine_tun, finetun
Look at inference routes that return log-probabilities, logits, confidence scores, or embeddings, and at models tuned on the data of one tenant. A tenant model must answer only that tenant, and completions must not return training records the caller may not read; where the model or its training data is an asset the caller may not read, raw scores and unbounded queries are a finding.

**Terminal and stored-view output**
Signals: terminal, ansi, escape_sequence, tty, stdout
Look at every write of model or tool output to a terminal, log viewer, admin page, notification, or export. Terminal control sequences must be removed or encoded, and each stored or secondary view must apply the encoding of its own context after the last conversion.

**Extracted channels from files and media**
Signals: ocr, transcri, caption, pdf, exif
Look at OCR, transcription, captioning, document parsing, and metadata extraction that feed a prompt. Each extracted channel, including hidden text, comments, and metadata, must keep its source label as untrusted data, and any action that follows must pass the same deterministic authorization as other ingested content.

**Generated-code execution boundary**
Signals: eval, exec, interpreter, notebook, sandbox
Look at every evaluator, interpreter, notebook, or process call that receives model-generated code or expressions, including preview and validation steps. Execution must wait for the trust decision on the exact artifact, and must run in a sandbox without host files, open network, or service credentials.

**Auto-approval rule matching**
Signals: approv, allowlist, auto_approve, permission, confirm
Look at the rules that let a tool call run without confirmation. The rule must match the canonical form that the executor interprets, so command chaining, substitution, option arguments, and path aliases cannot pass a prefix or pattern match. Input that the matcher cannot parse must require confirmation.

**Workspace-supplied agent configuration**
Signals: hooks, settings, agents, mcp, workspace
Look at agent settings, hooks, tool or server definitions, and instruction files that the agent reads from a repository or workspace. Before the user's trust decision for that workspace, none of them may start a process, widen permissions, change endpoints or credentials, or enter the prompt as instruction.

**Tool definition pinning and peer-bound credentials**
Signals: tool, oauth, mcp, definition, pin
Look at how a client stores approved tool definitions, cookies, tokens, and OAuth state for each tool server. Approval must be bound to the content of the definition and renewed when it changes. Each credential and callback must be bound to the authenticated server and the user session.

**Provider adapters and history compaction**
Signals: role, history, summar, truncat, adapter
Look at provider adapters, role mapping, summarization, and truncation of message history. The producer and role of each segment must survive every conversion. Tool results, memory, and user text must not be merged into a system or developer segment when a provider lacks the original role.

**Filter and policy path parity**
Signals: filter, guardrail, moderation, stream, fallback
Look at each deterministic input filter, output filter, and tool policy. It must apply on streaming, retry, fallback-model, and error paths, and must evaluate the decoded form that the model or tool consumes. Request or inference parameters from the caller must not disable it.

**Context sent to providers, traces, and training sets**
Signals: trace, langsmith, telemetry, training, dataset
Every destination of the assembled context: external model provider calls, prompt and completion traces, evaluation sets, fine-tuning data, and tool arguments. Each must receive only fields authorized for that reader and purpose, with tenant binding, redaction, bounded retention, and deletion that follows the source record.

## Universal moves (apply across the above)

- Draw four maps first: each execution identity, each capability, every writable context or memory source, and each output destination. Then connect the principal at the start to the authority at the end.
- Start at side-effecting tools and work backward through dispatcher, schema, confirmation, model context, retrieval, and ingestion. Start at durable memory reads and trace every writer.
- Compare direct, queued, retry, resume, batch, and delegated paths for the same action. The strongest gate must apply after arguments are final and before every side effect.

## Validation rules (apply before reporting ANY finding here)

1. Name the crossed boundary and observable result: attacker, affected principal or shared resource, execution identity, target, and unauthorized or unrequested action or disclosure.
2. For confused-deputy authority claims, prove the tool lacks requester-and-resource authorization and that the attacker cannot perform the same action normally. For action-binding claims, instead prove attacker-controlled content caused an action under the affected principal's authority that the principal did not intentionally request or approve. Valid generic authorization does not establish that intent.
3. For memory or retrieval claims, cite both the attacker-controlled write and the later cross-principal read or privileged decision. A shared record without a reachable consumer is not enough.
4. For action binding, establish the intentional request or normalized approved object, if any, and compare it with the object the handler uses. Confirm a locally observable unrequested action, mutation, duplicate, or authority change without extending the test into harmful execution. For schema disagreement, compare the normalized validated object with the handler's object.
5. For MCP identity claims, verify the authenticated connection, request correlation, tool namespace, and effective credential. Mark `needs_validation` if external server identity or deployment routing is required.
6. Return `confirmed` findings only with a complete source trace and meaningful result. Return `needs_validation` for a specific unresolved boundary fact and state the bounded local or owner-observed check needed to resolve it.
