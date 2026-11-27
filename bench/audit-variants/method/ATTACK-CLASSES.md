# Attack Classes

#### Attack classes — choose and split based on Phase 1

Select attack classes relevant to the application type. Not every class applies to every codebase. The list below is a starting point; add application-specific classes from Phase 1 and split large codebases per subsystem. Frame work as finding, validating, fixing, and prioritizing vulnerabilities. Keep validation to source review and bounded local fixtures; do not develop payload chains, test availability on live services, or take action in shared environments.

Use `confirmed` only when source evidence and bounded validation establish the full boundary and meaningful result. Use `needs_validation` when a specific deployment, provider, platform, identity, or runtime fact is unavailable; state the missing fact and the safe owner-observed or local check that resolves it.

> **Native / binary / kernel targets** (C/C++/Rust-unsafe, kernel modules, parsers and decoders, FFI, concurrent runtimes, binary loaders, JITs, firmware): use the memory-safety, integer/ABI, concurrency, binary-loader, and privileged-interface classes in [MEMORY-SAFETY-AND-BINARY.md](MEMORY-SAFETY-AND-BINARY.md).
>
> **AI / LLM / agent targets** (chatbots, RAG, persistent memory, tool-calling agents, MCP servers/clients, prompt assembly, or model-controlled actions): use the context, memory-poisoning, action-binding, tool-schema, MCP-identity, and output classes in [AI-AND-LLM.md](AI-AND-LLM.md).
>
> **HTTP, web, and identity targets** (ordinary web apps, APIs, reverse proxies, CDNs, gateways, custom HTTP parsers, sessions, CSRF, JWT, OAuth/OIDC, SAML, MFA, passkeys, account recovery/linking, API keys, or mTLS): use [WEB-PROTOCOL-AND-AUTH.md](WEB-PROTOCOL-AND-AUTH.md).
>
> **Client-side and browser targets** (SPAs, browser extensions, embedded webviews, service workers, browser storage, cross-window messaging, CORS, WebSockets, or DOM rendering): use [CLIENT-SIDE.md](CLIENT-SIDE.md).
>
> **Supply-chain and release targets** (dependency resolution, generated inputs, CI, release/signing/promotion, updates, plugins, or extensions): use [SUPPLY-CHAIN-AND-RELEASE.md](SUPPLY-CHAIN-AND-RELEASE.md).
>
> **Cloud and deployment targets** (IAM, infrastructure as code, containers/Kubernetes, service mesh, serverless/edge, ingress, provider events, or runtime configuration): use [CLOUD-AND-DEPLOYMENT.md](CLOUD-AND-DEPLOYMENT.md).
>
> **Protocol, RPC, and messaging targets** (gRPC, GraphQL transports, Protobuf/Cap'n Proto/Thrift, custom protocols, queues, brokers, pub/sub, webhooks, or streaming RPC): use [PROTOCOLS-RPC-AND-MESSAGING.md](PROTOCOLS-RPC-AND-MESSAGING.md).
>
> **Resource-exhaustion and availability targets** (untrusted work can consume shared CPU, memory, disk, connections, workers, queues, quotas, or operator-owned spend): use [RESOURCE-EXHAUSTION-AND-AVAILABILITY.md](RESOURCE-EXHAUSTION-AND-AVAILABILITY.md).
>
> **Data-isolation and lifecycle targets** (multi-tenant stores, caches/search, object links, analytics, export/backup, migration, deletion, retention, or restore): use [DATA-ISOLATION-AND-LIFECYCLE.md](DATA-ISOLATION-AND-LIFECYCLE.md).
>
> **Desktop, mobile, and local-IPC targets** (native apps, deep links, webview bridges, exported components, privileged helpers, local daemons, Unix sockets/XPC/Binder/D-Bus): use [DESKTOP-MOBILE-AND-LOCAL-IPC.md](DESKTOP-MOBILE-AND-LOCAL-IPC.md).

Read the code in two passes. Pass 1 starts from code that is present: follow untrusted input to the place where it has an effect. Pass 2 starts from a control that must be present: before you read an implementation, write down what each entry point and each security option needs, then find the line that applies it. A weakness of pass 2 has no line that looks wrong, so a reader who only follows input reads the file and reports nothing.

**Injection** (subagent_type: `general`)
Untrusted input that reaches an interpreter: query, HTML, shell, template, file path, redirect, deserializer, log, format string. Include names and metadata (field names, keys, headers, sort columns), stored data that other code uses later, and secondary systems (logs, caches, search indexes). Value escaping does not protect a name: a name needs a check against the set of registered names.

**Access control** (subagent_type: `general`)
A caller acts outside its authority. Confirm that each path uses the right permission for the right resource. Look for a second path to the same state change with a weaker check, a request field that overrides a restricted value, authentication without authorization, and bulk, export, or import operations without a check for each item.

**Resource and file handling** (subagent_type: `general`)
Path traversal (symlinks, encoded sequences), server-side requests to a destination that the caller chooses (redirects, a change of name resolution, parser differences), unsafe deserialization, archive extraction, temporary files, check-then-use races on files, and memory safety where the language permits unsafe access.

**Cryptography and secrets** (subagent_type: `general`)
Weak randomness for tokens, keys, and nonces. Secrets in source, logs, errors, URLs, and responses. An absent check of a MAC or signature, nonce reuse, a comparison of secrets that is not constant-time, encryption without authentication. An error path that continues without the cryptographic check.

**Business logic** (subagent_type: `general`)
For each workflow: steps skipped, repeated, or done out of order; partial failure without rollback; check-then-act that is not atomic; negative, zero, overflowing, and coerced values; the edges of expiry and time windows; the security posture when configuration is absent, a flag is off, or a dependency fails.

**Feature abuse and data leakage** (subagent_type: `general`)
A feature that works as designed and gives a result that was not intended: an export or backup above the level of the caller, an import that goes around validation, search, filter, or sort as an oracle, differences in errors, timing, or size that reveal existence, preview or draft tokens with a wide scope, a URL set by the caller that the server fetches.

**Chained vulnerabilities and trust boundaries** (subagent_type: `general`)
One component relies on a guarantee that another does not give. Compare the exact guarantee that the first produces with what the second assumes (truncation, coercion, normalization, tenant scope). Look for stored data that is used later in a stronger context, capabilities that grow after delegation, refresh, caching, or a role change, and stale state that is accepted after revoke, delete, restore, or rollback.

**Absent and uneven controls** (subagent_type: `general`)
This class is pass 2. For each item, name the control and the line that applies it, or report its absence:
- **Sibling comparison**: handlers, methods, message types, or wrappers that do the same kind of work. Does one have fewer checks (authentication, authorization, validation, wrapping, size limit, attempt limit) than the others?
- **One option, every path**: does each security option (proxy, name resolution, TLS settings, host allow-list, redirect limit, timeout, strict mode) reach every transport, protocol version, redirect, retry, and fallback? Does it survive a copy, merge, clone, or serialization of the options object?
- **Limits before authentication**: failed attempts at a login, token, code, or reset check; size of a body, message, or frame; number of items; nesting depth.
- **Values from the peer against local state**: identifiers, indexes, lengths, sequence numbers, and state names from the other side, checked against what this side created, owns, or expects. This applies to a client that reads from a server too.
- **Setup and first-run paths**: a decision "not set up yet" and an action in a separate step; an endpoint that stays open after setup.
- **Helpers written for trusted input**: a parser, expander, loader, or merge function for operator input, with convenience features (environment expansion, file inclusion, interpolation), called on data from a package, image, manifest, repository, request, or peer.
- **Authority given to a callee**: the environment, descriptors, credentials, working directory, and globals that a child process, plugin, hook, template, or sandboxed code gets, against what it needs.
- **Check and use on the same form**: a value checked in one form (raw, encoded, mixed case, not normalized) and used in another; a serializer whose output does not parse back to the same structure.
- **Indirect reach of a filtered property**: a filter that examines one element, key, or node at a time, and another element that can set, target, alias, or reference the filtered property.

An absent control is a finding only with a concrete boundary: name the caller who reaches the path, the control that is absent, the sibling or path that has it when one exists, and the result. Do not report an absent second layer when a control at a cited line gives the same guarantee.

**Wildcard** (subagent_type: `general`)
No category is given. Read code that looks boring, unfinished, experimental, or that exists for compatibility or as a fallback. Use the API in ways that the client never does. Combine features that were not designed together. Compare what the tests cover with what they do not cover. When something looks strange, read until you can state whether it is safe, and verify a comment that says that code is safe.

**Obvious things** (subagent_type: `general`)
Literal checks: secrets or default credentials in the source, comments that record an open security task, a debug mode that production can reach, debug, admin, or metrics endpoints without protection, dynamic code execution with input, permissive CORS with credentials, cookie attributes, open redirects, errors that show internals, dependencies without a pin. A flag is not a finding: trace the effect before you report it.
