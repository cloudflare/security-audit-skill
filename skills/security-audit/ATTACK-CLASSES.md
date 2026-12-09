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

**Injection** (subagent_type: `general`)
Trace untrusted input from entry point to dangerous sink. What counts as a "dangerous sink" depends on the application:
- Web apps: SQL queries, HTML output, shell commands, template engines, file paths, HTTP redirects, deserialization
- Libraries: any function that processes caller-supplied data without validation — buffer operations, parsers, format strings
- CLI tools: shell command construction, file path handling, environment variable interpolation
- Services: query construction, message serialization, log injection, LDAP/XPATH queries
- Client-side (browser/JS): DOM XSS, prototype pollution, `postMessage`/origin trust, and other browser-side classes — covered by the [CLIENT-SIDE.md](CLIENT-SIDE.md) companion blocks when selected

Do not stop at the obvious direct paths. Look for indirect injection: data stored safely, then retrieved and used in a dangerous context by different code. Look for injection through field names, keys, headers, and metadata — not just values. Look for injection into secondary systems (logs, caches, search indexes, analytics).

**Access control** (subagent_type: `general`)
Verify that a caller cannot do something outside its authority. Go beyond checking whether permission checks exist — verify they check the *right* permission for the *right* resource via the *right* mechanism:
- Is there a path to the same state change that checks a different (weaker) permission?
- Can a field in the request body override what the permission system intended to restrict?
- Are there endpoints that gate on authentication but forget authorization?
- Does the same resource have multiple access paths with inconsistent checks?
- What about bulk/batch/export/import operations — do they enforce per-item permissions?

For complex access models, split into separate agents for auth bypass vs authorization logic.

**Resource and file handling** (subagent_type: `general`)
- Path traversal (reading/writing outside intended directories) — including through symlinks, encoded sequences, and null bytes
- SSRF (making the application fetch attacker-controlled URLs) — including through redirects, DNS rebinding, and URL parser differentials
- Unsafe deserialization, archive extraction (zip slip), temp file handling
- Memory safety (if applicable): buffer overflows, use-after-free, integer overflow
- Race conditions on file operations (TOCTOU between check and use)

**Cryptography and secrets** (subagent_type: `general`)
- Weak randomness for security-critical values (tokens, keys, nonces)
- Hardcoded secrets, secrets in logs, error messages, URLs, or client-visible responses
- Broken key derivation, missing HMAC verification, nonce reuse
- Timing side-channels on secret comparison
- Misuse of crypto primitives (ECB mode, unauthenticated encryption, static IVs, etc.)
- What happens when crypto operations fail? Does the error path fall back to no-crypto?

**Business logic** (subagent_type: `general`)
Hunt logic errors by hand: standard scanners cannot find them, and they yield high-impact findings. For each major workflow:
- **State machine violations**: Can you skip steps? Go backwards? Reach an invalid state? What happens if you replay a completed flow? What about partial failure — if step 2 of 3 fails, is step 1 rolled back?
- **Race conditions with business impact**: Concurrent operations that produce invalid states (double-spend, double-approve, lost updates). Focus on operations that check-then-act non-atomically.
- **Numeric/quantity manipulation**: Negative values, zero values, overflow, precision loss, type coercion between string and number.
- **Domain-format validators and parsers**: Checksum, locale, date, currency, phone, ID, and postal-code validators that gate an accepted value or a security decision (authn/authz, payment, identity, or input to a sink). Compare the implementation against the published format or spec, and check boundary lengths, separators, Unicode digits, and accept-list vs reject-list behavior. A validator defect is a security finding only when it gates a boundary or affects a principal; generic correctness bugs with no affected principal are excluded.
- **Access boundary violations**: Not "does the permission check exist" but "is it the right check for the business rule?" Can input to one operation bypass a restriction enforced on a different operation for the same effect?
- **Implicit trust assumptions**: Data from storage, config, other components, or plugins assumed safe because "we validated it on the way in." What if a different code path wrote it?
- **Time-based logic**: Expiry checks, scheduling, rate windows, clock skew. What happens at exact boundary moments? What about timezone differences between components?
- **Plan and entitlement**: Does each paid feature, add-on, and count limit read the current server-side entitlement at the gate, with one atomic check for a count? Do a downgrade, cancellation, seat transfer, or failed payment end every copy of the grant?
- **Default and fallback behavior**: What is the security posture when config is missing? When a feature flag is off? When a dependency is unavailable? When the system is mid-migration?

**Feature abuse and data leakage** (subagent_type: `general`)
Legitimate features used for unintended purposes. Look for bugs in the design, not only in the code:
- **Export/backup as exfiltration**: Can a low-privilege user trigger an export, snapshot, or backup that includes data above their access level? Can they export other users' data? Does the export include deleted/draft/private content? Revision history that was supposed to be pruned?
- **Import/restore as injection**: Can import overwrite existing data? Can it create records that bypass normal validation? Can it inject content into collections the user has no write access to? Does it respect the same permission model as the UI?
- **Search/filter/sort as oracle**: Can search queries reveal whether content exists that the user cannot directly access? Do filter parameters let users probe statuses, roles, or fields they should not know about? Does sorting by a hidden field reveal its values through result ordering?
- **Enumeration through side effects**: Do error messages differ between "does not exist" and "no access"? Do response times differ? Response sizes? HTTP status codes? Can you enumerate users through password reset, invite, or registration flows?
- **Preview/draft/staging leakage**: Are preview tokens scoped to one item or do they unlock broader access? Can draft content be discovered through search, RSS feeds, sitemaps, or API listing endpoints? Can cache headers cause a CDN to serve private content publicly?
- **Notification/webhook as SSRF**: Can a user set a notification URL, webhook URL, or callback URL that the server fetches? Is it validated against internal networks? What about after a redirect?

**Chained vulnerabilities and trust boundaries** (subagent_type: `general`)
Individually allowed or contained behavior can become a vulnerability when another component or lifecycle step relies on a stronger guarantee:
- **Multi-step boundary failures**: Map what a low-privilege principal may read, write, invoke, and retain, then connect only concrete outputs to later trust decisions. Confirm each prerequisite and do not assume a downstream effect.
- **Cross-component trust gaps**: Component A validates input and passes it to component B. Compare the exact guarantee A produces with what B assumes, including truncation, type coercion, normalization, tenant scope, and plugin/extension access.
- **Second-order use**: Data safe when stored may become dangerous in a later context. A field name becomes a JSON path, a slug becomes a file path, escaped text enters raw rendering, or a stored string becomes a URL, regex, template, or policy expression.
- **Scope and capability growth**: Token, API-key, plugin, OAuth, MCP, or AI capabilities become broader after delegation, refresh, caching, role change, or composition. Name the concrete operation the resulting principal should not have.
- **Timing and ordering**: Review setup, migration, soft-delete, revoke/cache expiry, check/use, and validate/consume windows. Confirm stale state is accepted before reporting.
- **Rollback and recovery**: Undelete, restore, revision rollback, and cancellation must apply current ownership, validation, and authorization. Confirm which invalid state is restored.
- **Values that a trusted hop sets**: For each header, metadata field, context value, claim, or source address that the code treats as set by a trusted component, find the component that sets it and the paths on which it does not. Can the client, tenant code, an upstream response, a loop back through the system, or a rewrite set it first? Network location is not authentication.

**Absent and uneven controls** (subagent_type: `general`)
The other classes start from code that is present: a sink, a check, a primitive. This class starts from a control that must be present and is not, or that one path applies and another path does not. No line of such code looks wrong, so a reader can read the whole file and report nothing. Before you read an implementation, write down the controls that the entry point or the option must have. Then find the line that applies each one:
- **Sibling comparison**: List the handlers, methods, message types, or wrappers that do the same kind of work. Compare the checks of each: authentication, authorization, validation, sanitizing or wrapping, size limit, attempt limit. Does one sibling have fewer checks than the others? Was a method or a type added after the control was written and never brought under it?
- **One option, every path**: For each option that exists for security (proxy, name resolution, TLS settings, host allow-list, redirect limit, timeout, strict or sandbox mode), list every transport, protocol version, redirect, retry, fallback, and fast path. Does the option reach each one? Does it survive a copy, merge, clone, or serialization of the options object, including the values that a serializer drops (functions, class instances, unknown keys)?
- **Every path to the same effect**: List every way to reach a protected effect: each hostname and alias, default platform name, preview or version URL, port, protocol, API version, rewrite target, internal call, and direct origin. Does each path pass the same authentication, policy, and limits, evaluated on the request that the code finally receives?
- **State that outlives its request**: Module variables, singletons, caches, pooled connections with their session settings, async context, warm workers. Can the identity, headers, or tenant data of one request stay there and reach the next? Identity set for one request must be cleared on every exit, including errors. A handler that runs without a request (timer, scheduled job, queue consumer, socket event): where does it get its principal?
- **Limits on work before authentication**: What bounds the failed attempts at a login, token, code, or reset check? What bounds the size of a body, message, or frame, the number of items, and the nesting depth before the caller is known? State the secret or the resource that the absent bound protects.
- **Values from the peer against local state**: Identifiers, indexes, lengths, sequence numbers, and state names that the other side sends. Is each one checked against what this side created, owns, or expects in its current state? A client that reads from a server needs these checks as much as a server that reads from a client.
- **Names that reach an interpreter**: A sort column, field name, table, operator, direction, header name, or format that the request chooses. Value escaping does not protect a name. Is the name checked against the set of registered names before it goes into a query, path, template, or command?
- **Setup and first-run paths**: Does an installer, first-user, or bootstrap endpoint decide "not set up yet" and then act in a separate step? Can two requests both pass the decision? Is the endpoint closed after setup on every route that reaches it?
- **Helpers written for trusted input**: A parser, expander, loader, or merge function made for operator input (command line, local configuration, environment) often has convenience features: expansion from the process environment, file inclusion, interpolation, wildcard match. Is the same helper called on data from a package, image, manifest, repository, request, or peer? Name the convenience feature that the untrusted side then controls.
- **Authority given to a callee**: What does a child process, plugin, hook, template, or sandboxed code get from its parent: environment, open descriptors, credentials, working directory, globals? Compare what it gets with what it needs.
- **Check and use on the same form**: Is a value compared, matched, or validated in one form (raw, encoded, mixed case, not normalized) and used in another? Does the output of the serializer parse back to the same structure? Cite both lines: the check, and the later decode, normalize, resolve, or serialize step. When two components decide on the same bytes (an inspector and a parser, a signer and a resolver, a policy matcher and a router, a cache and an application), do they agree on duplicates, encodings, case, Unicode form, delimiters, and empty or trailing parts? Content above an inspection limit, or content that does not parse, must be blocked, not passed.
- **Indirect reach of a filtered property**: A filter or sanitizer examines one element, key, or node at a time. Can another element set, target, alias, or reference the filtered property (animation or binding targets, references, includes, prototypes, redirects)?
- **Failure paths**: When a check raises an error, times out, gets an absent or empty value, or loses its backing store (cache, database, remote service), does the code deny? Find each `catch`, default value, and early return on a security decision, and what the caller gets.

An absent control is a finding only with a concrete boundary: name the caller who reaches the path, the control that is absent, the sibling or path that has it when one exists, and the result. Do not report an absent second layer when a control at a cited line gives the same guarantee.

**More to check: API styles** (subagent_type: `general`)
- **Response field selection and property-level read policy**: Serializers, projections, and include, expand, or field-selection parameters on list, detail, search, error, and legacy responses. Output fields must come from an allowlist chosen by caller role, operation, and object state; returning the whole model or a related object is a defect when it holds a protected property.
  Signals: serializer, expand, projection, fields, select_related

**More to check: Authentication and identity** (subagent_type: `general`)
- **Credentials across redirect and connection reuse**: Outbound HTTP clients, proxies, and fetch helpers at each redirect, retry, and protocol fallback: authorization headers, cookies, stored host credentials, and client certificates must be dropped when the host, scheme, or port changes, and a pooled connection must be reused only for the same credential and peer identity.
  Signals: redirect, follow_redirects, authorization, keepalive, proxy
- **Canonical identifiers**: Identifier comparison must use one canonical case and Unicode form at registration, lookup, and cache key.
  Signals: casefold, normaliz, nfkc, unicode, lowercase

**More to check: Authorization and isolation of data** (subagent_type: `general`)
- **Property-level read exposure**: Response serializers, projections, field selectors, GraphQL selection sets, and computed fields: each property returned must pass a property policy for the caller's role, applied after field names and aliases resolve. An object-level check does not authorize every field of that object.
  Signals: serializer, resolver, projection, graphql, field
- **Property-level write allowlist**: Request binders, patch handlers, ORM bulk updates, nested attributes, and import rows: a server-side allowlist of writable properties for each role must apply. Aliases, old field names, and embedded objects must reach the same property decision as the canonical field.
  Signals: permit, fillable, guarded, mass_assign, nested_attributes, patch

**More to check: Business rules and abuse of value** (subagent_type: `general`)
- **Server recomputation of price and quote at commit**: Order, invoice, and transfer commit code: amounts, quantities, tax, shipping, and currency must be recomputed on the server from trusted item identifiers and one stored quote version, with checked decimal arithmetic, sign and maximum bounds, merged duplicate lines, and repricing when destination, currency, or exemption changes.
  Signals: price, quote, amount, tax, currency, checkout
- **Payment event binding and balanced lifecycle**: Payment provider callbacks and refund, dispute, and payout handlers: each event must be authenticated, deduplicated, and matched to one transaction by reference, amount, and currency; lifecycle state must only move forward; cumulative refunds and credits must never exceed the captured amount.
  Signals: payment, refund, dispute, payout, chargeback
- **Atomic benefit redemption**: Coupon, voucher, gift-card, reward, and credit redemption code: the eligibility check and the consumption must be one atomic write bound to principal, transaction, stacking group, expiry, and lifetime cap; refund or cancellation of the qualifying transaction must reverse the benefit.
  Signals: coupon, voucher, gift, reward, redeem, promo
- **Approval bound to the executed operation**: Approval, consent, and multi-party sign-off records in ordinary workflows: the executor must act on an immutable digest of requester, subject, resource, action, amount, scope, and version as rendered to the approver, reject later edits, reject the requester as approver, and consume the approval once.
  Signals: approv, sign_off, consent, requester
- **Outbound message limits and consent**: Handlers where a lower-trust action sends email, SMS, push, invitations, or notifications: a cumulative limit keyed on canonical actor, recipient, and template must apply before enqueue on every equivalent route, recipient consent or verification must be checked, and deliveries per trigger must be bounded.
  Signals: sms, email, sendmail, send_mail, notification, invit
- **Server-side challenge and risk-decision verification**: Challenge, bot-check, and risk-decision verification: the proof must be verified on the server before the protected effect, bound to the expected action, hostname, and actor, accepted once and only while fresh, and a verifier error or timeout must deny, on every route to that effect.
  Signals: captcha, turnstile, siteverify, challenge, risk_score
- **Aggregate bounds on bulk reads**: List, search, export, and profile routes: page size and total reach must be capped on the server, every representation of a record must return the same minimized fields, and cumulative reads must be counted per canonical actor across equivalent routes, not per route or per request.
  Signals: page_size, per_page, max_results, bulk, pagination

**More to check: Cryptography, secrets, and certificates** (subagent_type: `general`)
- **Password verifier storage**: Password verifier creation, login verification, and migration code: each must call a dedicated password-hashing function with a unique random salt, store algorithm and cost parameters at current work and memory settings, rehash on login, and keep no fast-digest or legacy verifier as fallback.
  Signals: password, bcrypt, argon2, scrypt, pbkdf2, md5
- **Cryptographic context binding**: Every encryption, decryption, signing, and verification call: associated data or a domain-separation label must bind key version, tenant, recipient set, purpose, and protocol, with envelope metadata authenticated, so the receiver rejects a valid object moved to another context or key-identifier scope.
  Signals: aad, associated_data, encrypt, decrypt, envelope, key_id
- **Uniform cryptographic failure and compression**: Decrypt and verify failure handlers, and any compression before encryption: the tag check must precede padding removal, parsing, or decompression; all failure causes must give one identical status, body, and connection behavior; secrets must not be compressed together with lower-trust input.
  Signals: decrypt, padding, mac, compress, gzip
- **Algorithm and parameter allowlist**: Every algorithm, mode, padding, key-size, and tag-length argument, including provider defaults and alias strings: each must resolve through one allowlist that excludes obsolete digests and ciphers, short keys, legacy padding, and truncated tags; no peer, header, or stored record may select outside it.
  Signals: algorithm, cipher, sha1, md5, ecb
- **Effective entropy of generated values**: Token, code, and key generation through to the final stored or sent string: the value must come from the system generator with no caller-managed seed, keep enough bits after truncation and encoding for its lifetime and attempt limit, and avoid modulo bias and generator state copied across fork.
  Signals: random, uuid, nonce, seed, entropy
- **Verified object is the consumed object**: Code that runs after signature verification on any signed format: the consumer must use the exact bytes or typed object the verifier returned, with no second parse, reserialization, or separate fetch of detached content, and the parser must reject duplicate keys and non-canonical encodings.
  Signals: verify, signature, jws, canonical, reserializ
- **In-repo primitive implementations**: In-repo or vendored implementations of ciphers, curves, big-number arithmetic, and signature math: they must validate points and parameters, contain no branch, table index, or early exit that depends on secret data, and pass published test vectors; otherwise require a maintained, version-pinned provider.
  Signals: curve, bigint, montgomery, scalar, ecdsa, ed25519

**More to check: Deployment and exposed services** (subagent_type: `general`)
- **Retired and shadow API routes**: Look at gateway and router tables for old versions, preview or staging hosts, and schema or introspection routes. Each routed version must have a current owner and the same authentication, authorization, and limits as the current version; retired versions must be unrouted at gateway and origin.
  Signals: v1, legacy, deprecated, staging, introspection, swagger
- **Sample and default content in release builds**: Look at release images, packaging, and reset or clone paths. Sample applications, demo tenants, example configurations, and default principals must be absent from release builds, and a reset must not restore a default credential or reopen setup on a reachable listener.
  Signals: sample, demo, default_password, seed, fixture
- **Mode flags as security gates**: Each route, authentication bypass, seed user, debug tool, or weaker setting that a mode flag turns on (`import.meta.env.DEV`, a `NODE_ENV` check, `app.get('env')`, `settings.DEBUG`, a `dev` profile, `cfg!(debug_assertions)`): the name of the flag is not its condition. Trace what sets the flag, when it is evaluated, and its value when unset (Express `env` and a check for not `production` are on when `NODE_ENV` is unset). Check which shipped builds and deployments turn it on, such as staging, preview, test, or self-hosted ones. Report when a lower-trust caller reaches a privileged action, sensitive data, or a weakened control there; dev-only code must be left out of the shipped build and routes, or require authorization.
  Signals: dev, meta, node_env, is_dev

**More to check: Exposure of data** (subagent_type: `general`)
- **Access control: field-level authorization of sent data**: Response serializers, include/expand selectors, graph resolvers, alternate formats and API versions, error bodies, emails, and webhook payloads: each must build output from an explicit field allowlist authorized for the recipient, never from the whole hydrated object. Compare sibling serializers of the same record for extra fields.
  Signals: serializer, to_json, response, webhook, payload
- **Obvious things: source maps and diagnostic build output**: Production build and bundler configuration, static-asset publish steps, and framework diagnostic settings: source maps with embedded original sources, build manifests, profilers, and management endpoints. Production output must exclude them, or serve them only behind reader authorization, and old deployment slots must not keep them reachable.
  Signals: sourcemap, source_map, devtool, actuator, profiler

**More to check: Files, parsers, and serialization** (subagent_type: `general`)
- **XML external resource resolution**: Every XML parser, schema validator, and stylesheet transformer that receives untrusted documents: DTD processing, external entities, external schemas, XInclude, stylesheet imports, document functions, and extension functions must be disabled or routed through a denying resolver. Verify the library defaults at the pinned version.
  Signals: xml, dtd, entity, xinclude, xslt, lxml, saxparser
- **Object deserialization of untrusted bytes**: Decoders that build any type from request, cookie, cache, queue, or file bytes: Java `readObject`, `XMLDecoder`, XStream, and SnakeYAML; PHP `unserialize`, and file calls on `phar://` paths before PHP 8.0; Ruby `Marshal.load` and unsafe `YAML.load`; Python `pickle`, `shelve`, `torch.load`, `joblib`, and unsafe `yaml.load`; .NET `BinaryFormatter` and `LosFormatter`; JSON type tags (Jackson default typing, Json.NET `TypeNameHandling`, fastjson `autoType`). Lower-trust bytes must reach only a data-only format or a closed type allowlist; the gadget classes of the libraries are enough.
  Signals: deserializ, unserialize, pickle, marshal, loads, read_object, object_input_stream, binary_formatter, type_name_handling, auto_type, phar
- **Signed serialized state with a known key**: State that the server signs and gives to the client (ASP.NET ViewState, Rails cookies, Flask and Django signed sessions): the key must be unique to the deployment and absent from the repository, samples, images, and framework defaults, and the signature must be checked before decoding; ViewState with the MAC off needs no key. A known key with a decoder that builds types runs code; with a data-only decoder it forges the session.
  Signals: viewstate, machine_key, validation_key, decryption_key, secret_key, itsdangerous, cookies_serializer, session_serializer
- **Rooted and device path components**: Each path join that takes a caller-supplied component: on every supported platform, rooted, drive-relative, network-share, device, extended-length, alternate-stream, and pseudo-file names must be rejected before the join, because many join functions discard the base when the component is rooted.
  Signals: filepath, path_join, drive, unc, win32
- **Caller-selected file targets**: Every request or stored field that names a file to read, write, delete, include, or load, even with no traversal: the value must be an opaque identifier or allow-listed handle, resolved to an object the caller is authorized for, and checked at use time by the consuming process.
  Signals: filename, file_path, filepath, sendfile, send_file
- **One file-type decision**: Each place that decides a file's type (extension, declared type, leading bytes, successful parse, response header): one decision from decoded content must govern acceptance, storage, and serving. Ambiguous or trailing content is rejected, and responses carry a fixed type, a no-sniff header, and attachment disposition.
  Signals: mime, content_type, magic, extension, upload, sniff
- **Uploads that the server runs or includes**: Upload handlers and their target directories: stored files and extracted archives must be outside every root where a handler maps script extensions (`.php`, `.phtml`, `.phar`, `.jsp`, `.aspx`, `.cgi`), and the server must not read `.htaccess`, `web.config`, or `.user.ini` there. The check is an allowlist, without case, on every extension of the final decoded name; the declared content type is not a check. A path that an upload controls must not reach `include`, `require`, a template render, or a class loader.
  Signals: upload, move_uploaded_file, htaccess, pathinfo, document_root, multipart, multer
- **Active content in exported files**: Every exporter that writes user-controlled fields to spreadsheet, delimited, calendar, contact, or document formats: the final serializer must force each field to literal text, so that no formula prefix, link, or external reference is active after leading whitespace, locale delimiters, conversion, or a round-trip import.
  Signals: csv, xlsx, ics, vcard, spreadsheet
- **Filename lifecycle**: The client-supplied filename through its whole life: storage must use a generated identifier. The display name is normalized once, with collision checks for case, Unicode form, reserved names, trailing dots, and truncation, and is encoded for each download header, log, command, and UI use.
  Signals: filename, original_name, originalname, content_disposition, upload
- **File creation permissions and placement**: Each call that creates, copies, restores, or backs up a sensitive file: the restrictive mode and owner must be set at creation, not after. Inherited ACLs and preserved modes are reset, and backups, editor files, and exports are never placed under a served or shared root.
  Signals: chmod, umask, mkstemp, o_creat, backup, permission

**More to check: Firmware and devices** (subagent_type: `general`)
- **Debug and manufacturing capability in production builds**: Debug-port, serial-console, and manufacturing-command configuration in production builds: each capability must be disabled or require device-bound authorization per operation, and must be gated on a lifecycle state that no boot mode, strap, or maintenance command can move back.
  Signals: jtag, uart, swd, manufactur, fuse, debug
- **Secret-independent and fault-tolerant security decisions**: Verification and secret-handling routines in boot, authentication, and cryptographic code: branches, table indexes, and loop lengths must not depend on secrets; pass/fail results must default to failure, use non-trivial encoded values, and be checked more than once before a security transition.
  Signals: memcmp, constant_time, glitch, fault, boot
- **Presence and interlock inputs**: Handlers that reset, recover, unlock, override an interlock, or enable an actuator: presence and interlock inputs must come from signals that software and the command channel cannot write, must be fresh for that one action, and must select the denied or safe state when lost or stale.
  Signals: interlock, presence, actuator, button, unlock

**More to check: Interpreters and injection** (subagent_type: `general`)
- **Option injection in argument vectors**: Process calls that place request, file, or stored values in an argument array: a value must not be read as an option, subcommand, or response file. Require an end-of-options marker, a fixed option set, and validated positionals. An argument array without these is not a control.
  Signals: exec, spawn, subprocess, argv, child_process
- **Command strings passed to a shell**: Calls that give one command string to a shell or a word splitter (`sh -c`, `cmd /c`, `shell=True`, `system`, `popen`, backticks, `child_process.exec`, `spawn` with `shell: true`, `Runtime.exec` with one string, a batch-file target): lower-trust values go in as separate arguments or environment values, never into the string. The quoting function of the platform (`shlex.quote`, `escapeshellarg`) is a control only for one whole argument of a POSIX shell; a homemade quoting function is not a control.
  Signals: shell, popen, passthru, shlex, subprocess, child_process, exec
- **Formula cells in exports**: Writers of CSV and spreadsheet exports: each cell from stored or imported data must be encoded as literal text for the target spreadsheet, also after leading whitespace or control characters and after delimiter or locale conversion. Native spreadsheet formats must write string cells, never formula cells.
  Signals: csv, xlsx, spreadsheet, cell, formula
- **Mail, outbound header, and line-protocol writers**: Code that composes mail (recipients, subject, display names, custom headers), outbound request headers, or commands for a line-based backend protocol: fields must pass through a structured address, header, or framing library; line breaks and delimiters are rejected after final decoding; header names and commands are server-owned.
  Signals: smtp, mail, header, crlf, recipient, subject
- **Operator objects and raw fragments in query builders**: Filter, sort, projection, and relation inputs passed to a document store, query builder, or search, graph, or analytics client: each must be a scalar of the expected type or a member of a closed schema. Reject caller-supplied operator keys, nested objects, raw fragments, and pipeline stages.
  Signals: mongo, aggregate, knex, sequelize, elasticsearch, raw_query
- **Expression engines and generated code**: Calls that evaluate or compile expressions, rules, workflow conditions, syntax trees, or source text written to disk and loaded later: the program text and tree nodes must be server-owned. Lower-trust data, including model or converter output, enters only as typed variables, without host-object, reflection, or method access.
  Signals: eval, expression, compile, ast, spel, ognl, mvel
- **Template source from input**: Calls that compile or render a template from a string (`render_template_string`, Jinja `from_string`, Jinja, Mako, or Django `Template(...)`, Go `template.New(...).Parse`, `Handlebars.compile`, `ERB.new`, Velocity `evaluate`, Freemarker, a Spring view name or Thymeleaf fragment from input): the template text must be a server-owned file or constant, and lower-trust text enters only as a context variable. Where tenants edit templates, the engine sandbox must be on and block host objects and helpers that reach them.
  Signals: template, render_template_string, jinja, erb, handlebars, mustache, velocity, freemarker, thymeleaf, twig
- **Output-context encoding in server templates**: Server-rendered views: autoescape must be on for every template that emits markup, and each raw helper (`|safe`, `mark_safe`, `Markup(...)`, `html_safe`, `raw`, `{{{ }}}`, `{!! !!}`, Go `template.HTML` or `text/template` for HTML, `v-html` or `dangerouslySetInnerHTML` in server rendering) gets only server-owned or sanitized markup. HTML escaping does not protect a value in a script block, an event or unquoted attribute, a URL, or CSS: each needs the encoder of its context, and a URL needs a scheme allowlist that blocks `javascript:`.
  Signals: autoescape, mark_safe, html_safe, safe, markup, dangerously_set_inner_html, sanitiz
- **Names resolved by the runtime**: Class, module, include, callback, variable, and naming-lookup strings that the runtime resolves (reflection, autoload, include paths, directory or naming lookups, variable extraction, configuration keys): each name must map through a closed caller-specific registry. Remote loading, protocol handlers, and fallback into internal names must be off.
  Signals: reflect, for_name, autoload, jndi, extract, class_loader
- **Directory filters and distinguished names**: Directory search filters and distinguished names built from usernames, group names, or synced identity fields: use the library's filter and name builders. Filter escaping must not be applied to a name component, or the reverse. Attribute names and controls come from a fixed map.
  Signals: ldap, dn, filter, directory, active_directory
- **Format and pattern text from input**: Format strings and regular-expression patterns: the format or pattern text must be constant or server-owned. Lower-trust text enters only as a typed argument or literal-quoted at the engine boundary, with server-owned flags and replacement syntax. Check argument indexing, attribute traversal, and match semantics, not only cost.
  Signals: regex, reg_exp, sprintf, format_string, pattern
- **Log record structure**: Log calls and structured-log field merges: lower-trust values must not create a record boundary, overwrite a fixed field such as severity or source, or carry terminal control bytes. Alerting and automation that read logs must act on authenticated event metadata, not on message text.
  Signals: logger, logging, syslog, audit, log_entry

**More to check: Outbound requests between services** (subagent_type: `general`)
- **Credential bound to the destination**: Outbound clients that attach an authorization header, cookie, client certificate, proxy credential, or request signature: on every redirect, retry, and re-parse, the credential must be removed or recomputed when scheme, host, or port changes, and a signature must bind the canonical authority.
  Signals: authorization, redirect, proxy, signature, sigv4
- **Derived fetches of renderers and importers**: Server-side renderers, converters, headless browsers, previewers, and importers that parse supplied content: every derived request (stylesheet, image, frame, font, manifest, feed, archive member) must pass the same destination policy as the top-level reference, through request interception or network isolation of the renderer.
  Signals: puppeteer, playwright, headless, wkhtmltopdf, render, pdf
- **Stored delivery destinations**: Stored webhook, callback, and notification destinations: the worker must apply destination policy to the effective address at each delivery, retry, and replay, not only at registration. Update, disablement, deletion, and tenant transfer must invalidate queued jobs. The host that passed ownership verification must be the delivery host.
  Signals: webhook, callback, delivery, retry, destination
- **Address classification, not host text**: Destination allow-lists and deny-lists that compare host strings or patterns: the check must classify the parsed binary address, covering loopback, private, link-local, IPv4-mapped and translated IPv6, zone identifiers, and non-decimal IPv4 forms, and must reject userinfo, repeated encoding, and ambiguous delimiters.
  Signals: ipaddress, ip_address, private, loopback, cidr, ssrf
- **Scheme, handler, port, and socket selection**: Fetch libraries and transfer tools with more than one protocol backend: an explicit scheme allow-list must apply to the first request and to each redirect, unused handlers must be disabled, and request input must not select a port, local socket path, or proxy tunnel target outside a fixed set.
  Signals: scheme, protocol, curl, socket_path, gopher, port
- **Approved address is the connected address**: The line that resolves a hostname for the destination check and the line that connects: every A and AAAA answer must be approved, and the connection must use the approved address or repeat the check at connect time, including through proxies, retries, and pooled connections.
  Signals: dns, lookup, getaddrinfo, connect, rebind, resolve

**More to check: Protocols and messaging** (subagent_type: `general`)
- **TLS negotiation and endpoint identity**: TLS setup code and configuration for every client and listener: verifier callbacks, hostname checks, minimum version, cipher lists, opportunistic-upgrade handlers, resumption caches. Chain and name validation must be on, a minimum version enforced, the upgrade mandatory with buffered plaintext discarded, and resumed sessions bound to the validated identity.
  Signals: tls, ssl, starttls, hostname, cipher, resumption
- **Resolved names as trust decisions**: Every resolved name or address used in a trust decision: reverse-lookup allowlists, check-then-connect sequences, pooled or reconnecting clients. The connection must use the exact address that was checked, each reconnect must re-apply destination policy, and peer identity must never rest on a name lookup.
  Signals: reverse_dns, gethostbyaddr, ptr, reconnect, lookup

**More to check: Sandboxes and untrusted code** (subagent_type: `general`)
- **Restricted interpreter object graph**: Every object, callback, error value, and module loader that a host passes into a restricted script realm: none may lead to host constructors, prototypes, reflection, or native bindings; modules must resolve from an explicit map; and an OS-level boundary must confine the interpreter process itself.
  Signals: vm, sandbox, realm, isolate, quickjs

**More to check: Smart contracts and consensus** (subagent_type: `general`)
- **Signed-digest domain binding and signer counting**: Every digest that a signature verifier rebuilds: it must bind chain, verifying contract, action, signer-scoped nonce, and expiry in an unambiguous encoding; the nonce must be consumed atomically; malleable signature forms must be rejected; threshold checks must count each validated, current signer once.
  Signals: ecrecover, eip712, nonce, permit, signature, threshold
- **Rounding direction and ledger conservation**: Share, fee, reward, and exchange-rate code: it must multiply before dividing, convert decimal scales explicitly, round against the caller on entry and exit, credit the measured balance change and not the requested amount, and price shares from internally tracked totals that direct donations cannot move.
  Signals: shares, decimals, round, total_assets, mul_div
- **Contract caller checks and initializer closure**: Each state-changing contract function, fallback, batch path, and module hook: authorization must check the immediate caller, never the transaction originator, before any mutation; initializers must run atomically with deployment, be disabled on implementation contracts, and sit behind a monotonic version guard.
  Signals: only_owner, onlyowner, initializer, upgradeable, payable
- **Commit before external call; check call result**: Every external call, value transfer, and token hook in contract code: state must be committed before the call, or one lock must cover every entry point and pricing view that shares the state; every call result must be checked, and a failure must revert the dependent accounting.
  Signals: reentran, non_reentrant, safe_transfer, external_call
- **Participant-movable price, power, entropy, and order**: Inputs to a value-bearing decision that a participant can move within one transaction or block: prices need freshness, round-completeness, decimal, and deviation checks; voting power needs an earlier snapshot; entropy must not come from block fields; swaps and claims need a caller-set minimum outcome and deadline.
  Signals: oracle, price, twap, slippage, deadline, votes
- **Upgrade layout, delegated target, and address code identity**: Proxy upgrades, delegated-execution targets, and trusted addresses: a target must come from a fixed authorized set and never from input; a new implementation must keep storage slot order and namespaces; trust in a predicted or deployed address must bind deployer, salt, and code hash, not code size.
  Signals: delegatecall, implementation, create2, extcodesize, storage_slot, proxy

**Wildcard** (subagent_type: `general`)
You are not given a category. Find vulnerabilities outside the standard classes already assigned.

Read code that looks boring or disconnected from security. Follow incomplete, experimental, compatibility, and fallback features, but retain the same concrete boundary and validation requirements as every other class.

Use these starting points, but do not limit yourself to them:
- What is the strangest code in the codebase? Why does it exist? What happens if it is abused?
- Are there any features that feel half-finished, experimental, or bolted on? Those have the weakest security because they got the least review.
- What happens if you use the API in a way the frontend never would? The UI constrains users, but the API does not. What API calls are possible but never made by the client?
- Are there any hidden or undocumented endpoints, parameters, headers, or features? Look at route registrations, middleware, and config for things that are not in the docs.
- What happens when you mix features that were not designed to work together? Localization + preview + caching. Import + plugins + webhooks. OAuth + impersonation + API keys.
- Is there anything interesting in the git history? Reverted security fixes, commented-out auth checks, secrets that were committed then removed (still in history).
- Which valid-account actions affect other users, shared integrity, availability, or operator-owned cost? Verify containment, quotas, authorization, and recovery around those actions.
- Which operations are irreversible or require elevated confirmation? Bind authorization and approval to the final principal, action, and resource.
- What assumptions does the code make about the environment? That the database is local, that the clock is accurate, that DNS is trustworthy, that the filesystem is case-sensitive?
- Look at the test files — what are they **not** testing? Compare the edge cases the developer thought about (tests exist) with the ones they did not (no tests).

Pursue anomalies inside your assigned scope until the invariant is settled. If something looks strange, read it until you can state whether it is safe. If a function has a comment explaining why it is safe, verify the explanation. If a variable is named `temp` or `hack` or `legacy`, read it closely.

**Obvious things** (subagent_type: `general`)
Other agents hunt subtle bugs. This agent checks the basic exposures that are easy to overlook because everyone assumes someone else already checked them:
- Are there any hardcoded passwords, API keys, tokens, or secrets in the source? (grep for `password`, `secret`, `apikey`, `token`, `Bearer`, `-----BEGIN`, common default passwords)
- Are there any TODO/FIXME/HACK/XXX comments that reference security? (`TODO: add auth`, `FIXME: validate input`, `HACK: skip permission check`)
- Is debug mode / dev mode properly gated? Can it be enabled in production via environment variable, query parameter, or header?
- Are there test/example/seed credentials that work in production?
- Is there a `/debug`, `/admin`, `/test`, `/status`, `/health`, `/metrics`, `/env`, `/.env`, `/config` endpoint that is unprotected?
- Are there any `.env`, `.env.local`, `credentials.json`, `*.pem`, `*.key` files checked into the repo?
- Does the `.gitignore` actually cover secrets, uploads, and local config?
- Are dependencies pinned? Are there known CVEs in the dependency tree? (check lockfiles)
- Are there any `eval()`, `exec()`, `child_process`, `Function()`, `vm.runInContext`, `import()` with dynamic input?
- Are CORS headers set to `*` or overly permissive? Is `Access-Control-Allow-Credentials` combined with a wildcard origin?
- Are cookies missing `HttpOnly`, `Secure`, or `SameSite` attributes?
- Are there any open redirects? (parameters named `redirect`, `return`, `next`, `url`, `goto`, `continue` that feed into redirects without validation)
- Is TLS enforced? Are there any HTTP-only endpoints?
- Are error responses in production returning stack traces, internal paths, or SQL errors?

This agent does not need to be creative. It needs to be thorough and literal. Check every item. Report each result.

**Important**: For any finding this agent reports, it must verify the full code path, not just surface appearance. If a cookie is missing `HttpOnly`, check whether the cookie contains security-sensitive data and whether JS needs to read it by design. If an error message contains a field name, check whether the field is ever actually populated with sensitive data. A flag is not a finding — trace the impact before reporting.
