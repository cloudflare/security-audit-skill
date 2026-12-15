# AI, LLM, and Agent Hunting

#### When to use this file

If a language model has a part in a trust-sensitive decision, then use this file. The file applies to these items:

- chatbots and assistants
- RAG pipelines
- persistent agent memory
- agent loops and tool-call loops
- MCP servers and clients
- code that builds prompts from untrusted input
- code that consumes model output and acts on it

The important data flow is *untrusted content → model or memory → capability, authority, or sink*.

Use this file together with `ATTACK-CLASSES.md`. Do not use this file as a replacement for `ATTACK-CLASSES.md`. These items stay ordinary trust boundaries:

- transport
- access control
- query construction
- filesystem use
- output rendering

This file covers the model-specific delegation layer. Divide a large target into these parts:

- retrieval
- memory
- tool dispatch
- MCP
- output handling

## Core discipline (include in every agent prompt for this domain)

```
- Prompt injection alone is not a finding. Require a code-level boundary failure. In a code-level boundary failure, the content does one of these actions:
  - enters the context of a different principal
  - invokes authority that the requester does not have
  - discloses data that the requester cannot read
  - drives a sink that the requester cannot reach directly
- These items are untrusted inputs:
  - model output
  - memory
  - tool descriptions
  - MCP responses
  Point to the code that does one of these actions:
  - grants authority
  - trusts output
  - writes durable state
  - feeds a sink
- A guardrail prompt is not a security boundary. Count only these controls:
  - deterministic checks
  - resource-scoped authorization
  - isolation
  - binding
  - constrained credentials
- State these items:
  - the attacker
  - the affected principal
  - the effective execution identity
  - the resource
  - the exact action
  - the authority that the action used
  - the observable impact
  A requester can make an intentional direct request to use the authority that the requester already has. This request is not a delegation defect only because a model executes it.
- Authorization and action binding are separate controls. If these two conditions are true, then the result is an action-binding failure:
  - Attacker-controlled content causes an action under the valid authority of an affected principal.
  - The affected principal did not intentionally request or approve the exact action.
- If source evidence and bounded local validation establish the boundary and the result, then classify the candidate as `confirmed`. Do not classify any candidate as `confirmed` without this evidence and this validation. If one of these required behaviors is not observable locally, then use `needs_validation`:
  - provider behavior
  - deployment behavior
  - model behavior
  - renderer behavior
  - identity behavior
```

## Context, retrieval, and memory attack classes (subagent_type: `general`)

**Indirect injection through retrieved or ingested content**
An attacker can write content that enters the model context of a different principal. The content can be one of these items:

- a RAG document
- an indexed page
- a file
- an email
- an issue body
- a tool response
- metadata

For each source, trace these items:

- who can write the source
- how retrieval scopes the source
- whose session consumes the source
- which capability that session enables

Examine each of these controls separately:

- isolation
- resource authorization
- binding to the intent of the principal that consumes the content

The defect is the absence of a deterministic control. Persuasive text alone is not the defect.

**Cross-session or cross-tenant context bleed**
The code keys one of these items too broadly:

- conversation history
- embeddings
- retrieval results
- prompt caches

Make sure that the tenant filter and the ACL filter are in the query itself and in each cache key. If an alternate query, a shared cache, or a batch path omits the tenant field, then a tenant field on an object is not enforcement.

**Persistent memory poisoning**
The code writes attacker-controlled content or model summaries into memory. Later, that memory has an effect on a different task, a different user, or a privileged session. Examine these items:

- who can create, update, merge, and delete memory
- the provenance and the tenant scope of the memory

Do low-trust observations become durable instructions or durable facts? Does retrieval distinguish user preferences from tool policy?

A user can intentionally save memory. If the code uses that memory only for the intentional, allowed requests of that user, then the memory is not a cross-boundary finding.

**Prompt role and provenance confusion**
Prompt assembly lets untrusted text impersonate one of these items:

- a system message
- a prior turn
- a tool result
- a policy
- a memory record

Look for these items:

- string concatenation
- untyped history
- caller-controlled role fields
- serialization round trips that lose source labels

Make sure that the forged provenance changes a deterministic trust decision or reaches a meaningful capability.

## Tool and action attack classes (subagent_type: `general`)

**Tool-argument injection into a downstream sink**
Model-produced arguments reach one of these sinks without handler-side validation:

- SQL
- shell
- file
- URL-fetch
- privileged APIs

Treat the tool schema as a step that parses the input. Then trace each field from the decoded call to the sink. Structured output makes the shape narrower. Structured output does not establish these properties:

- authorization
- safe paths
- safe URLs
- query semantics

**Excessive agency and confused-deputy authority**
The agent uses a service identity or a broad credential. The tool handler does not do a second check of the permission that the requester has on the named resource. Examine the effective identity. Can the requester perform that exact action through the normal product interface? If the code enforces a per-user query scope on a shared credential, then the shared credential is not a defect.

**Action-confirmation and approval binding**
A user approves one described action. The execution can then use one of these items:

- changed arguments
- a different resource
- a different principal
- a later model turn

If these two conditions are true, then an action-binding failure also occurs:

- Attacker-controlled content causes a side effect under the valid authority of an affected principal.
- The affected principal did not intentionally request or approve the side effect.

Even if generic authorization permits the affected principal to perform the action, the action-binding failure occurs.

Does the intent or the confirmation bind each of these items?

- the normalized tool name
- the complete argument object
- the requester
- the target
- the amount
- the expiry
- the batch membership

Examine retries and resumed sessions. An approval must not authorize a mutated side effect or a duplicate side effect.

**Tool-schema and dispatcher disagreement**
The schema accepts an input that the dispatcher or the handler interprets differently. The input can be one of these items:

- aliases
- extra fields
- duplicate keys
- coercions
- nested free-form objects
- out-of-range values

Compare these items:

- schema validation
- canonicalization
- generated bindings
- handler defaults

Validate the values again at the location where they become resource selectors or security-relevant options.

**Unbounded delegated action loops**
A bounded request can enqueue repeated work of one of these types:

- spend
- send
- mutation
- external API work

None of these controls applies to the work:

- a per-request budget
- per-action authorization
- cancellation
- idempotency control

Make sure that there is an impact on one of these items:

- shared cost
- quotas
- other users
- durable state

Do not exhaust a service as a test. Use a code-level account of the work and a locally bounded loop.

## MCP and sub-agent trust classes (subagent_type: `general`)

**Sub-agent and MCP trust inheritance**
A delegated task does not receive only the least required authority. Instead, the delegated task receives one of these items in full:

- the session
- the credentials
- the memory
- the capabilities

Examine these items:

- the principal and the tenant that the code carries into each call
- how the code narrows the capability
- the credential audience

Does the code treat delegated results as untrusted on return?

**MCP server and tool identity confusion**
The code does not route calls or results by the authenticated connection and the open request. Instead, the code routes them by one of these items, which an attacker can influence:

- server names
- tool names
- request IDs
- resource URIs
- model-selected aliases

Can two servers claim the same tool identity or the same resource identity? Does a reconnect change the binding? Can a response from one server satisfy an open request of a different server?

**MCP metadata and schema as policy**
The code trusts one of these fields from an MCP peer as policy or as authorization:

- tool descriptions
- resource metadata
- prompts
- completion hints
- schemas

These fields can guide the model. These fields cannot grant capability. Find the controls that stay authoritative when the metadata conflicts:

- the deterministic allowlist
- the server identity check
- the handler authorization

## Output and disclosure attack classes (subagent_type: `general`)

**Insecure output rendering**
Model output reaches a sink that executes content. The code does not apply the required encoding and the required policy of that sink. The sink is one of these types:

- HTML
- Markdown
- template
- URL
- command

If a browser renders the output, then use `CLIENT-SIDE.md` to examine auto-loaded resources and CSP or sanitization. Renderer behavior outside the repository makes the candidate `needs_validation`.

**Sensitive context extraction**
The assembled context contains one of these items:

- credentials
- the data of a different user
- private source
- policy values that themselves grant access

User-influenced output discloses these items. Read the prompt assembly code and the data-fetch code. If the disclosure of generic instructions or of behavior does not cross a data boundary, then the disclosure is not a finding.

## Universal moves (apply across the above)

- First, draw these four maps:
  - each execution identity
  - each capability
  - each writable context source or memory source
  - each output destination

  Then connect the principal at the start to the authority at the end.
- Start at the tools that have a side effect. Then trace backward through these stages:
  - dispatcher
  - schema
  - confirmation
  - model context
  - retrieval
  - ingestion

  Start at durable memory reads. Trace each writer.
- For the same action, compare these paths:
  - direct
  - queued
  - retry
  - resume
  - batch
  - delegated

  The strongest gate must apply after the arguments are final and before each side effect.

## Validation rules (apply before reporting ANY finding here)

1. Name the crossed boundary and the observable result. Include these items:
   - the attacker
   - the affected principal or the shared resource
   - the execution identity
   - the target
   - the unauthorized or unrequested action or disclosure
2. If the claim is about confused-deputy authority, then prove these two facts:
   - The tool does not have requester-and-resource authorization.
   - The attacker cannot perform the same action normally.

   If the claim is about action binding, then prove these two facts instead:
   - Attacker-controlled content caused an action under the authority of the affected principal.
   - The affected principal did not intentionally request or approve that action.

   Valid generic authorization does not establish that intent.
3. If the claim is about memory or retrieval, then cite the attacker-controlled write. Also cite the later cross-principal read or the later privileged decision. A shared record without a reachable consumer is not sufficient.
4. If the claim is about action binding and an intentional request or a normalized approved object exists, then establish it. Compare it with the object that the handler uses. Make sure that one of these unrequested results is locally observable:
   - an action
   - a mutation
   - a duplicate
   - an authority change

   Do not extend the test into harmful execution. If the claim is about schema disagreement, then compare the normalized validated object with the object that the handler uses.
5. If the claim is about MCP identity, then examine these items:
   - the authenticated connection
   - the request correlation
   - the tool namespace
   - the effective credential

   If the claim requires external server identity or deployment routing, then classify the candidate as `needs_validation`.
6. If a finding has a complete source trace and a meaningful result, then return the finding as `confirmed`. Do not return a `confirmed` finding without these two items. If a specific boundary fact stays unresolved, then return `needs_validation`. State the check that is necessary to resolve the fact. This check is a bounded local check or an owner-observed check.
