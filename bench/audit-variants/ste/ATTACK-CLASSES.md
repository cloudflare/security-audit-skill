# Attack Classes

#### Attack classes — choose and split based on Phase 1

Select the attack classes that are relevant to the application type. Not every class applies to every codebase. Use the list below as a start. Add the application-specific classes from Phase 1. If the codebase is large, then split the codebase per subsystem. Describe the work as four tasks: to find, to validate, to fix, and to prioritize vulnerabilities.

Limit validation to source review and bounded local fixtures. Do not develop payload chains. Do not test availability on live services. Do not take action in shared environments.

If source evidence and bounded validation establish the full boundary and the meaningful result, then use `confirmed`. If not, then do not use `confirmed`. If a specific deployment, provider, platform, identity, or runtime fact is not available, then use `needs_validation`. State the fact that is not available. Also state the safe check that supplies this fact. The check can be owner-observed or local.

> **Native / binary / kernel targets**: Use the classes in [MEMORY-SAFETY-AND-BINARY.md](MEMORY-SAFETY-AND-BINARY.md) for these targets.
> - Targets: C/C++/Rust-unsafe, kernel modules, parsers and decoders, FFI, concurrent runtimes, binary loaders, JITs, firmware.
> - Classes: memory-safety, integer/ABI, concurrency, binary-loader, privileged-interface.
>
> **AI / LLM / agent targets**: Use the classes in [AI-AND-LLM.md](AI-AND-LLM.md) for these targets.
> - Targets: chatbots, RAG, persistent memory, tool-calling agents, MCP servers/clients, prompt assembly, model-controlled actions.
> - Classes: context, memory-poisoning, action-binding, tool-schema, MCP-identity, output.
>
> **HTTP, web, and identity targets**: Use [WEB-PROTOCOL-AND-AUTH.md](WEB-PROTOCOL-AND-AUTH.md) for these targets.
> - Targets: ordinary web apps, APIs, reverse proxies, CDNs, gateways, custom HTTP parsers, sessions, CSRF, JWT, OAuth/OIDC, SAML, MFA, passkeys, account recovery/linking, API keys, mTLS.
>
> **Client-side and browser targets**: Use [CLIENT-SIDE.md](CLIENT-SIDE.md) for these targets.
> - Targets: SPAs, browser extensions, embedded webviews, service workers, browser storage, cross-window messaging, CORS, WebSockets, DOM rendering.
>
> **Supply-chain and release targets**: Use [SUPPLY-CHAIN-AND-RELEASE.md](SUPPLY-CHAIN-AND-RELEASE.md) for these targets.
> - Targets: dependency resolution, generated inputs, CI, release/signing/promotion, updates, plugins, extensions.
>
> **Cloud and deployment targets**: Use [CLOUD-AND-DEPLOYMENT.md](CLOUD-AND-DEPLOYMENT.md) for these targets.
> - Targets: IAM, infrastructure as code, containers/Kubernetes, service mesh, serverless/edge, ingress, provider events, runtime configuration.
>
> **Protocol, RPC, and messaging targets**: Use [PROTOCOLS-RPC-AND-MESSAGING.md](PROTOCOLS-RPC-AND-MESSAGING.md) for these targets.
> - Targets: gRPC, GraphQL transports, Protobuf/Cap'n Proto/Thrift, custom protocols, queues, brokers, pub/sub, webhooks, streaming RPC.
>
> **Resource-exhaustion and availability targets**: If untrusted work can consume one of these resources, then use [RESOURCE-EXHAUSTION-AND-AVAILABILITY.md](RESOURCE-EXHAUSTION-AND-AVAILABILITY.md).
> - Resources: shared CPU, memory, disk, connections, workers, queues, quotas, operator-owned spend.
>
> **Data-isolation and lifecycle targets**: Use [DATA-ISOLATION-AND-LIFECYCLE.md](DATA-ISOLATION-AND-LIFECYCLE.md) for these targets.
> - Targets: multi-tenant stores, caches/search, object links, analytics, export/backup, migration, deletion, retention, restore.
>
> **Desktop, mobile, and local-IPC targets**: Use [DESKTOP-MOBILE-AND-LOCAL-IPC.md](DESKTOP-MOBILE-AND-LOCAL-IPC.md) for these targets.
> - Targets: native apps, deep links, webview bridges, exported components, privileged helpers, local daemons, Unix sockets/XPC/Binder/D-Bus.

**Injection** (subagent_type: `general`)
Trace the untrusted input from the entry point to the dangerous sink. The definition of a "dangerous sink" depends on the application:
- Web apps: SQL queries, HTML output, shell commands, template engines, file paths, HTTP redirects, deserialization
- Libraries: each function that processes caller-supplied data without validation (buffer operations, parsers, format strings)
- CLI tools: shell command construction, use of file paths, environment variable interpolation
- Services: query construction, message serialization, log injection, LDAP/XPATH queries
- Client-side (browser/JS): DOM XSS, prototype pollution, `postMessage`/origin trust, and other browser-side classes. If you select the [CLIENT-SIDE.md](CLIENT-SIDE.md) companion blocks, then those blocks cover these classes.

Do not stop at the obvious direct paths. Look for indirect injection. In indirect injection, the application stores the data safely. Then, different code retrieves the data and uses the data in a dangerous context.

Look for injection through field names, keys, headers, and metadata. Do not look only at values. Look for injection into secondary systems (logs, caches, search indexes, analytics).

**Access control** (subagent_type: `general`)
Make sure that a caller cannot do an operation that is outside its authority. It is not sufficient to find that permission checks exist. Make sure that each check uses the *right* permission for the *right* resource through the *right* mechanism:
- Is there a path to the same state change that uses a check of a different (weaker) permission?
- Can a field in the request body override the restriction that the permission system intended?
- Are there endpoints that gate on authentication but omit authorization?
- Does the same resource have multiple access paths with checks that are not consistent?
- Do the bulk/batch/export/import operations enforce per-item permissions?

If the access model is complex, then use separate agents for auth bypass and for authorization logic.

**Resource and file handling** (subagent_type: `general`)
- Path traversal: the application reads or writes outside the intended directories. Include path traversal through symlinks, encoded sequences, and null bytes.
- SSRF: the application fetches attacker-controlled URLs. Include SSRF through redirects, DNS rebinding, and URL parser differentials.
- Unsafe deserialization, unsafe archive extraction (zip slip), unsafe use of temp files
- Memory safety (if applicable): buffer overflows, use-after-free, integer overflow
- Race conditions on file operations (TOCTOU between check and use)

**Cryptography and secrets** (subagent_type: `general`)
- Weak randomness for security-critical values (tokens, keys, nonces)
- Hardcoded secrets, and secrets in logs, error messages, URLs, or client-visible responses
- Broken key derivation, absence of HMAC verification, nonce reuse
- Timing side-channels on secret comparison
- Misuse of crypto primitives (ECB mode, unauthenticated encryption, static IVs, and others)
- If a crypto operation fails, what occurs? Does the error path fall back to no-crypto?

**Business logic** (subagent_type: `general`)
Look for logic errors manually. Standard scanners cannot find logic errors. Logic errors give high-impact findings. Examine each major workflow for these items:
- **State machine violations**: Can you skip steps? Can you go backwards? Can you reach an invalid state? If you replay a completed flow, what occurs? What occurs after a partial failure? If step 2 of 3 fails, does the application roll back step 1?
- **Race conditions with business impact**: Look for concurrent operations that cause invalid states (double-spend, double-approve, lost updates). Focus on operations that do the check and the action non-atomically.
- **Numeric/quantity manipulation**: Negative values, zero values, overflow, precision loss, type coercion between string and number.
- **Access boundary violations**: The question is not "does the permission check exist". The question is "is it the right check for the business rule?" Can input to one operation bypass a restriction that the application enforces on a different operation with the same effect?
- **Implicit trust assumptions**: The code assumes that data from storage, config, other components, or plugins is safe. The reason for the assumption is "we validated the data at entry." If a different code path wrote the data, what occurs?
- **Time-based logic**: Expiry checks, schedules, rate windows, clock skew. What occurs at the exact boundary moments? What occurs if the components have different timezones?
- **Default and fallback behavior**: If the config is absent, what is the security posture? If a feature flag is off, what is the security posture? If a dependency is not available, what is the security posture? If the system is in the middle of a migration, what is the security posture?

**Feature abuse and data leakage** (subagent_type: `general`)
A user can use legitimate features for unintended purposes. Look for vulnerabilities in the design, not only in the code:
- **Export/backup as exfiltration**: Can a low-privilege user trigger an export, snapshot, or backup that includes data above the access level of that user? Can the user export the data of other users? Does the export include deleted/draft/private content? Does the export include revision history that the application must prune?
- **Import/restore as injection**: Can an import overwrite data that exists? Can an import create records that bypass normal validation? Can an import inject content into collections for which the user has no write access? Does the import obey the same permission model as the UI?
- **Search/filter/sort as oracle**: Can search queries reveal the existence of content that the user cannot access directly? Do filter parameters let users probe statuses, roles, or fields that the users must not know about? If a user sorts by a hidden field, does the result order reveal the values of that field?
- **Enumeration through side effects**: Are the error messages different for "does not exist" and for "no access"? Are the response times different? Are the response sizes different? Are the HTTP status codes different? Can you enumerate users through password reset, invite, or registration flows?
- **Preview/draft/staging leakage**: Does each preview token have a scope of one item, or does the token unlock broader access? Can a user discover draft content through search, RSS feeds, sitemaps, or API list endpoints? Can cache headers cause a CDN to serve private content publicly?
- **Notification/webhook as SSRF**: Can a user set a notification URL, webhook URL, or callback URL that the server fetches? Does the server validate the URL against internal networks? Does the server also validate the URL after a redirect?

**Chained vulnerabilities and trust boundaries** (subagent_type: `general`)
The application can allow or contain each behavior individually. If another component or lifecycle step relies on a stronger guarantee, then that behavior can become a vulnerability:
- **Multi-step boundary failures**: Map the items that a low-privilege principal can read, write, invoke, and retain. Then connect only concrete outputs to later trust decisions. Make sure that each prerequisite is true. Do not assume a downstream effect.
- **Cross-component trust gaps**: Component A validates input and passes the input to component B. Compare the exact guarantee that A gives with the guarantee that B assumes. Include truncation, type coercion, normalization, tenant scope, and plugin/extension access.
- **Second-order use**: Data that is safe when the application stores it can become dangerous in a later context. A field name becomes a JSON path. A slug becomes a file path. Escaped text goes into raw rendering. A stored string becomes a URL, regex, template, or policy expression.
- **Scope and capability growth**: These capabilities can become broader: token, API-key, plugin, OAuth, MCP, AI. The growth occurs after these events: delegation, refresh, caching, role change, composition. Name the concrete operation that the principal must not have after the growth.
- **Timing and ordering**: Examine these windows: setup, migration, soft-delete, revoke/cache expiry, check/use, validate/consume. Before you report a finding, make sure that the application accepts stale state.
- **Rollback and recovery**: Undelete, restore, revision rollback, and cancellation must apply current ownership, validation, and authorization. Identify the invalid state that the operation restores.

**Wildcard** (subagent_type: `general`)
You do not have an assigned category. Find vulnerabilities that are outside the assigned standard classes.

Read code that looks dull or unrelated to security. Follow incomplete, experimental, compatibility, and fallback features. Apply the same concrete boundary requirements and validation requirements that apply to each other class.

Start with these points, but do not limit your work to them:
- What is the strangest code in the codebase? Why does it exist? If someone abuses this code, what occurs?
- Are there features that look partially complete, experimental, or added later without integration? Those features have the weakest security because they got the least review.
- If you use the API in a way that the frontend never uses, what occurs? The UI constrains users, but the API does not. Which possible API calls does the client never make?
- Are there hidden or undocumented endpoints, parameters, headers, or features? Look in route registrations, middleware, and config for items that are not in the docs.
- If you mix features that the developers did not design to work together, what occurs? Localization + preview + caching. Import + plugins + webhooks. OAuth + impersonation + API keys.
- Does the git history contain items of interest? Look for reverted security fixes, commented-out auth checks, and secrets that a developer committed and then removed. These secrets are still in the history.
- Which valid-account actions affect other users, shared integrity, availability, or operator-owned cost? Make sure that containment, quotas, authorization, and recovery are correct for those actions.
- Which operations are irreversible or require elevated confirmation? Bind authorization and approval to the final principal, action, and resource.
- Which assumptions does the code make about the environment? Does the code assume that the database is local? Does the code assume that the clock is accurate? Does the code assume that DNS is trustworthy? Does the code assume that the filesystem is case-sensitive?
- Look at the test files. What do the tests **not** test? Compare two sets of edge cases. The developer considered the first set (tests exist). The developer did not consider the second set (no tests).

Follow each anomaly in your assigned scope until you settle the invariant. If an item looks strange, then read it until you can state that it is safe or not safe. If a function has a comment that explains why the function is safe, then make sure that the explanation is correct. If a variable has the name `temp` or `hack` or `legacy`, then read it carefully.

**Obvious things** (subagent_type: `general`)
Other agents look for subtle vulnerabilities. This agent examines the basic exposures. These exposures are easy to overlook because each person assumes that a different person already examined them:
- Are there hardcoded passwords, API keys, tokens, or secrets in the source? (Grep for these items: `password`, `secret`, `apikey`, `token`, `Bearer`, `-----BEGIN`, common default passwords.)
- Are there TODO/FIXME/HACK/XXX comments that refer to security? (`TODO: add auth`, `FIXME: validate input`, `HACK: skip permission check`)
- Does the application gate debug mode / dev mode correctly? Can an environment variable, query parameter, or header enable the mode in production?
- Are there test/example/seed credentials that work in production?
- Is there a `/debug`, `/admin`, `/test`, `/status`, `/health`, `/metrics`, `/env`, `/.env`, `/config` endpoint that has no protection?
- Did someone commit `.env`, `.env.local`, `credentials.json`, `*.pem`, `*.key` files to the repo?
- Does the `.gitignore` cover secrets, uploads, and local config?
- Do the dependencies have pinned versions? Are there known CVEs in the dependency tree? (Examine the lockfiles.)
- Is there `eval()`, `exec()`, `child_process`, `Function()`, `vm.runInContext`, `import()` with dynamic input?
- Do the CORS headers have the value `*`, or are they too permissive? Does the application combine `Access-Control-Allow-Credentials` with a wildcard origin?
- Are there cookies without the `HttpOnly`, `Secure`, or `SameSite` attributes?
- Are there open redirects? (Look for parameters with these names that feed redirects without validation: `redirect`, `return`, `next`, `url`, `goto`, `continue`.)
- Does the application enforce TLS? Are there HTTP-only endpoints?
- Do the error responses in production return stack traces, internal paths, or SQL errors?

It is not necessary for this agent to be creative. This agent must be thorough and literal. Examine each item. Report each result.

**Important**: For each finding that this agent reports, the agent must examine the full code path. The surface appearance is not sufficient. If a cookie does not have `HttpOnly`, then find if the cookie contains security-sensitive data. Also find if JS must read the cookie by design. If an error message contains a field name, then find if the application ever puts sensitive data in that field.

An indication is not a finding. Before you report a finding, trace the impact.
