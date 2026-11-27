# Client-Side and Browser Hunting

#### When to use this file

If a browser makes important trust decisions or renders untrusted content, use this file. This file applies to these items:

- Single-page apps
- Browser extensions
- Embedded webviews
- Service workers
- Offline applications
- Code that renders attacker-influenceable content into the DOM
- Code that receives cross-window messages
- Code that uses browser storage

These paths include sources that the server never sees. Examples are URL fragments, `window.name`, `postMessage`, and previously cached content.

Use this file together with `ATTACK-CLASSES.md`. This file includes browser sources and sinks, origin boundaries, browser persistence, and cross-site state oracles. For the native side of a webview bridge, use `DESKTOP-MOBILE-AND-LOCAL-IPC.md`. For server-side CSRF, sessions, and auth callbacks, use `WEB-PROTOCOL-AND-AUTH.md`.

## Core discipline (include in every agent prompt for this domain)

```
- A client-side candidate must have a controllable source. It must also have a sink that executes or discloses data. Name the source and the sink. Show that attacker-influenced data reaches the sink.
- The impact must reach the session of a victim, a different origin, or shared persistence. Self-injection is not a finding. Disclosure of data that belongs to the attacker is not a finding.
- These items are real controls: framework escape, browser same-origin policy, CSP, COOP/CORP, service-worker scope, and modern noopener defaults. Verify these controls before you assign impact.
- All code in one origin shares the browser storage and the caches. The browser storage and the caches can stay after the login state ends. For each record, identify who writes it and who reads it. For each record, also identify which account, tenant, or worker lifecycle clears it.
- If you have complete source evidence and bounded local tests in a browser, use `confirmed`. In all other conditions, do not use `confirmed`. Some evidence needs the behavior of a renderer, an extension permission, a deployed header, or a browser policy. If this behavior is necessary but not available, use `needs_validation`.
```

## DOM and object-state attack classes (subagent_type: `general`)

**DOM-based XSS**
Trace data from these sources:

- `location` fields
- `document.referrer`
- `window.name`
- Message data
- Storage
- Document state that the browser controls

Trace the data into these sinks:

- `innerHTML`
- `outerHTML`
- `document.write`
- APIs that evaluate a string
- Executable URLs
- jQuery HTML APIs
- Framework APIs that bypass the framework escape

If the framework escapes an interpolation, then the interpolation is not a finding.

**DOM clobbering**
Attacker-injected `id` or `name` attributes shadow a value that the code trusts later. The value can be a global, a form property, a configuration object, or an initialization flag. A finding must have a markup path that keeps the attribute. A finding must also have a security-relevant use of the clobbered value.

**Prototype pollution and gadget chain**
An attacker-controlled key reaches a recursive write. Examples of a recursive write are deep merge and path assignment. The write modifies the prototype state. Then a reachable gadget uses the polluted property to change authorization, execution, navigation, or the rendered output. `JSON.parse`, a shallow copy, or pollution without a gadget is not sufficient for a finding.

## Cross-origin messaging and network attack classes (subagent_type: `general`)

**`postMessage` origin and source trust**
A handler does a sensitive action with `event.data`, but it does not use an exact origin allowlist. If two or more frames share an origin, the handler must also check for the expected `event.source`. On the send side, the code sends sensitive data to `*`. Then the data reaches an unintended embedder. A weak match of the origin is not an origin check. A weak match uses a substring, a prefix, a suffix, or an unanchored regex.

**Cross-site WebSocket request use**
A WebSocket upgrade accepts ambient cookies from an untrusted origin. The upgrade has no `Origin` check and no channel-specific token. As a result, the untrusted origin can use the session of the victim to read or mutate data. Verify the upgrade behavior. Verify also that there is a security-relevant message handler.

**Credentialed CORS trust**
The server reflects `Origin` or does a weak match of `Origin`. The server also permits credentials and returns sensitive responses. Browsers reject a bare wildcard with credentials. Report only the actual path of the reflected or permitted origin. Report only the actual cross-origin data or mutation.

## Service-worker and browser-storage attack classes (subagent_type: `general`)

**Service-worker registration and scope takeover**
Attacker-influenceable content can do one of these actions:

- It can become the registered worker script.
- It can control a path that receives a `Service-Worker-Allowed` scope that is too wide.
- It can change update imports that have no integrity control.

Verify the final script URL, the response MIME type, the origin, and the scope. Verify also who controls each imported script. A normal same-origin worker with the intended scope is not a finding.

**Service-worker cache and identity confusion**
The worker caches personalized responses. The cache policy of the worker does not include the account, the tenant, the authorization state, or the request mode. Then the worker serves these responses after an account switch or a logout. Examine these items:

- Fetch-event routes
- Cache names and cache keys
- Navigation fallbacks
- Cache cleanup
- Error paths or offline paths that can return the earlier response of a different user

**Browser-storage disclosure and stale authorization**
Tokens, private responses, draft data, or authorization decisions stay in one of these locations:

- `localStorage`
- `sessionStorage`
- IndexedDB
- Cache Storage
- Extension storage
- Client state

Then a different account or a less-trusted same-origin component can read this data. Storage of a token alone is not a finding. A finding must have a realistic reader with less authority, or continued use after revocation or logout.

**Cross-context storage and broadcast confusion**
`storage` events, `BroadcastChannel`, shared workers, or origin-wide caches carry identity or commands between tabs. The code does not bind the identity or the commands to the current session. Examine account switches, private and public windows, and tenant changes. Examine also stale tabs that can overwrite newer auth state.

## Cross-site information leak classes (subagent_type: `general`)

**XS-Leaks and cross-origin state oracles**
An attacker page can distinguish protected cross-origin state while the browser attaches the credentials of the victim. The attacker page uses one of these signals:

- Resource load events or resource error events
- Frame state or window state
- Redirect behavior
- Time measurements
- Cache state
- Response size

A finding must have one concrete predicate that discloses a secret. An example is a predicate that tells if a private object, a role, or an account exists. Generic variance in time measurements is not a finding. The availability of a public resource is not a finding.

**Window and opener state disclosure**
This class has two cases. In the first case, the permitted metadata or the navigation result of a cross-origin window discloses protected state. In the second case, a retained opener relationship or a retained named-window relationship lets an attacker-controlled page influence a privileged navigation. Examine COOP, frame protections, `noopener`, and the exact origin. Examine also if the observable state is confidential.

## UI-redress and navigation attack classes (subagent_type: `general`)

**Clickjacking**
A framed action that changes state does not have effective `frame-ancestors`, `X-Frame-Options`, or equivalent UI isolation. A finding must have the sensitive action. Verify that the action can complete in the framed state. Headers that are absent from read-only content are hardening notes.

**Client-side navigation confusion**
A client source controls a redirect or a navigation that has no scheme policy and no destination policy. This includes executable `javascript:` or `data:` destinations. Reverse tabnabbing applies only in one of these conditions:

- The code explicitly keeps `window.opener`.
- The code uses `window.open` without isolation.
- The code supports a browser that has no implicit `noopener`.

## Universal moves (apply across the above)

- Start from the DOM, navigation, worker, message, and storage sinks. Then trace backward to browser-only sources and server-controlled sources. Record the browser policy that must stop the path.
- Use a local test origin and dummy accounts for the tests. Test account switch, logout, worker update, offline fallback, and stale-tab state. Do not use production users, production origins, or shared services.
- For XS-Leaks, list only the predicates that the source and the local browser behavior prove. Then identify the response headers or the render choice that can remove the oracle.

## Validation rules (apply before reporting ANY finding here)

1. Cite the source, the sink, the browser policy, the affected origin or session, and the observable mutation or disclosure.
2. For prototype pollution, prove the recursive write and a security-relevant gadget. For DOM clobbering, prove that the markup survives and that the code uses the shadowed value.
3. For service workers and storage, prove lifecycle reachability. An attacker-controlled write or an attacker-controlled cache entry must reach a different account, a different tenant, or a later authorization state.
4. For messages, CORS, WebSocket, and XS-Leaks, show the exact validation of the origin or source. Show also the protected state or the protected action that the path exposes. Verify that CSP, COOP/CORP, cookies, and the SameSite policy do not already block the path.
5. If a finding has a complete client path and bounded local evidence, return it as `confirmed`. In all other conditions, do not return a finding as `confirmed`. Return `needs_validation` together with the precise item that an owner must verify. The item can be a deployed header, an extension permission, a browser version, or a renderer behavior.
