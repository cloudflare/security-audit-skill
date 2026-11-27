# HTTP-Protocol and Authentication Hunting

#### When to use this file

If the target uses HTTP at a parse, cache, browser-authentication, or identity boundary, then use this file. Such targets are:

- web applications
- APIs
- reverse proxies
- CDNs
- gateways
- custom HTTP servers
- services that implement one or more of these items:
  - sessions
  - JWT
  - OAuth/OIDC
  - SAML
  - password recovery
  - MFA
  - passkeys
  - API keys
  - mTLS

Use this file together with `ATTACK-CLASSES.md`. The access-control review asks if a principal has permission to do an operation. This file asks if the HTTP layer or the identity layer can confuse the item to which the operation belongs. That item can be a principal, a request, an assurance level, or a token.

Select classes from Phase 1. Divide a large target into these parts:

- request framing and cache policy
- browser authentication
- federated identity
- strong authentication and recovery
- service credentials
- session lifecycle

If one server is behind a managed proxy that you cannot observe, then the source can confirm only a small smuggling surface. If the target is a proxy or a custom parser, then the source can confirm a much larger smuggling surface.

## Core discipline (include in every agent prompt for this domain)

```
- A framing finding or a cache finding needs two interpretations of the same request, response, or key. Name the two components. Give the exact normalized value at each component.
- For each credential, find the verification of the signature or of the secret. Find also each binding that the role of the credential makes necessary. These are the bindings:
  - issuer
  - audience
  - origin
  - RP
  - client
  - session
  - principal
  - resource
  - assurance
  - expiry
  - one-time state
- Each item in this list is a trust decision. Trace each item to the identity or the response that it affects.
  - Host
  - Forwarded
  - X-Forwarded-*
  - Origin
  - Referer
  - redirect targets
  - callback state
  - request-derived URLs
- A missing header, cookie attribute, MFA prompt, or rate limit is not a finding by itself. A finding must have an accepted invalid request, a cross-principal impact, an assurance downgrade, or a credential disclosure.
- Use the classification `confirmed` only with complete source evidence and with bounded local request tests and token tests. If one of these items is necessary but not visible, then use `needs_validation`:
  - proxy
  - IdP
  - browser
  - certificate
  - secret
  - deployed configuration
```

## HTTP framing and cache attack classes (subagent_type: `general`)

**Request framing and desynchronization**
The front end and the back end disagree on the request length or on the header normalization. Review these items:

- multiple `Content-Length` values
- `Transfer-Encoding`
- HTTP/2 or HTTP/3 downgrade
- header-name normalization
- forbidden connection headers
- CR/LF conversion

Confirm which bytes one component assigns to a request. Confirm which bytes the peer component assigns to the next request.

**Web cache poisoning through unkeyed input**
A request value changes the cached content or the security-relevant headers, but the cache key does not contain that value. Compare the construction of the cache key with each response variant. Include these items in the comparison:

- forwarded host/scheme
- selected cookies
- query normalization
- language/device headers
- authorization state

**Cache deception and private-response caching**
The cache routes a private dynamic path as a public static asset. As an alternative, the target caches a response whose identity inputs and authorization inputs are missing from the policy. Compare the edge cacheability with the application route parser, the suffix/path-parameter normalization, and the response cache directives.

**Host and forwarded-header trust**
Untrusted host metadata or proxy metadata determines one or more of these items:

- absolute URLs
- tenant routes
- callbacks
- reset links
- cache keys
- the client address that authorization uses

Confirm who can supply the header. Confirm if the trusted ingress removes the client-provided copies.

**Response-header injection**
Untrusted data with unsafe control characters or unsafe normalization goes into `Location`, `Set-Cookie`, CSP, or a different response header. Before you report the finding, verify if the framework rejects the data. A finding must have a security-relevant change of the response.

## Browser-session attack classes (subagent_type: `general`)

**Ordinary CSRF**
A browser sends ambient credentials to an endpoint that changes state. The endpoint accepts a cross-site request without an effective anti-CSRF token, same-site request binding, or strict Origin/Referer validation. Make an inventory of each cookie-authenticated mutation. Include these routes:

- form
- JSON-like
- multipart
- method-override
- legacy

SameSite is effective only for the cookie contexts and the browser contexts in actual use. Login CSRF and cross-site subresource requests can have different requirements.

**Session fixation and invalidation**
The target does not rotate session identifiers on one of these events:

- login
- account switch
- MFA completion
- impersonation
- other privilege changes

As an alternative, session identifiers stay valid after logout, password change, revocation, and account disable. Review these items:

- server sessions
- refresh tokens
- signed cookies
- websocket state
- cache copies
- fallback endpoints

**Cookie scope and transport**
One of these conditions applies to a sensitive cookie:

- The cookie has an over-broad `Domain` or `Path`.
- The cookie can cross an insecure transport.
- The cookie conflicts with a sibling cookie that a different component selects differently.

If no realistic less-trusted origin, network position, or browser path can get or replace the credential, then missing flags alone stay hardening notes.

## Federated-identity attack classes (subagent_type: `general`)

First, identify the role. Authorization-server controls, for example the redirect allowlist and code issuance, do not belong to a relying-party client. Verification defects and binding defects belong to the component that consumes the artifact.

**JWT verification and claim binding**
Review the signature verification and the server-pinned algorithm and key source. Then review `exp`, `nbf`, `aud`, and `iss`. Review `kid`, `jku`, and `x5u` as untrusted key selectors. Review also the duplicate/header normalization and the decode-without-verify paths. A valid token for a different service is invalid here, even if a trusted issuer signed that token.

**OAuth/OIDC request and callback binding**
Validate these items:

- exact `redirect_uri` ownership, if the target is the authorization server
- session-bound `state`
- PKCE and authorization-code binding, if applicable
- ID-token issuer/audience/signature/nonce
- selected-IdP binding in multi-provider flows

Compare the initial callback, retry, mobile/deep-link, and account-link routes.

**SAML signed-object and assertion binding**
Make sure that the element with the verified signature is the same element that the target uses as identity. Review these items:

- unsigned/fallback paths
- safe configuration of the XML parser
- canonicalization differences
- freshness/binding fields

Examples of freshness/binding fields are validity windows, audience/recipient, request correlation, and replay state.

## MFA, passkey, and account-transition attack classes (subagent_type: `general`)

**MFA enrollment and assurance downgrade**
Each of these operations needs the intended prior assurance:

- enrollment
- replacement
- disablement
- recovery-code generation
- trusted-device creation
- fallback login

Make sure that a valid first factor cannot enroll or replace the second factor without policy-required fresh authentication. Make sure that disabled factors or stale factors do not continue to authorize sessions.

**Step-up binding and bypass**
A successful challenge upgrades the wrong item. The wrong item is a session, an account, a tenant, an action, or an API request. As an alternative, an alternate route omits the assurance check. Bind the challenge to these items:

- principal
- current session
- assurance target
- operation or resource, if necessary
- expiry
- one-time completion

Compare these paths:

- UI
- API
- batch
- recovery
- resumed-flow

**WebAuthn and passkey verification**
At registration, bind these items to the session that started the registration:

- challenge
- RP ID
- expected origin
- credential
- user/userHandle
- algorithm
- policy-required user verification

At authentication, verify these items:

- challenge
- RP/origin
- credential membership
- signature
- intended user presence/verification

Review the account-discovery flows and the linking flows for userHandle or credential-to-account confusion. If the product does not treat regressions as a clone signal, then the way it handles the signature counter is not meaningful.

**Account linking and identity collision**
This requirement applies when a principal adds one of these items to an account that exists:

- IdP
- passkey
- email
- phone
- device
- external account

The addition must require all of these conditions:

- a current authenticated session
- verified ownership of the new identity
- policy-required step-up
- callback state bound to the account that initiated linking

Review the unlink/relink paths and the invite-acceptance paths for verified-identifier collisions or tenant collisions.

**Password reset and broader recovery**
One of these items often becomes the weakest authentication path:

- recovery tokens
- support/admin recovery
- backup codes
- device migration
- email or phone change

Verify these items:

- token randomness
- user/action binding
- expiry
- one-time state
- rate/accounting controls
- delivery URL trust
- invalidation of prior tokens and sessions

Different responses that reveal only public account existence are not automatically security findings.

## API-key and mTLS attack classes (subagent_type: `general`)

**API-key scope and resource binding**
A key authenticates to broader tenants, resources, actions, or environments than its server-side record grants. As an alternative, request parameters override those bindings. Review these items:

- key lookup
- prefix/full-secret verification
- type confusion between publishable keys and secret keys
- scope checks
- rotation
- revocation caches
- bulk endpoints

**API-key exposure and unsafe transport**
Keys appear in one or more of these locations:

- client bundles
- URLs
- redirects
- logs
- error paths
- build artifacts
- responses accessible to a lower-trust principal

A public identifier with the name "key" is not a secret. Confirm the key type. Confirm the authority that disclosure gives.

**mTLS peer and application-identity confusion**
A process does one of these actions:

- The process trusts client-certificate identity headers from any network peer.
- The process verifies a chain but incorrectly maps attacker-influenceable subject text to an account.
- The process accepts a certificate for the wrong trust domain, extended usage, audience, or validity policy.

If a trusted proxy terminates mTLS, then verify these three conditions:

- Only that proxy can connect.
- The proxy removes inbound identity headers.
- The backend binds the sanitized identity to the request.

**Certificate lifecycle fallback**
Expired, revoked, missing, or renewal-failed certificates cause a silent fallback to bearer-only operation or anonymous operation. As an alternative, long-lived pooled connections keep authorization after revocation. If deployment revocation data is missing, then the result is `needs_validation`. The source can confirm an in-repo fail-open branch.

## Universal moves (apply across the above)

- For each credential and each challenge, examine each step in this sequence: issue → store → transmit → consume → refresh → revoke. Compare these paths:
  - normal
  - error
  - retry
  - migration
  - legacy
  - account-switch
- List each entry point to the same identity. List each route to the same sensitive operation. The effective policy is the weakest parallel path. The effective policy is not the most carefully made UI.
- Directly compare the normalization of these components:
  - parser
  - proxy
  - router
  - cache
  - application

  For local validation, give identical bounded request fixtures to each component. Do not send traffic to a live deployment.
- For recovery and linking, draw the before/after graph of the account. Each edge must name these items:
  - the current principal
  - proof of the new identity
  - required assurance
  - callback/session binding
  - revocation effect

## Validation rules (apply before reporting ANY finding here)

1. Apply a source-visibility gate. These items can be outside the repository:
   - proxy chains
   - edge cache keys
   - IdP policy
   - certificate trust
   - browser cookie behavior
   - secrets
   - deployed auth modes

   Do not assert missing infrastructure behavior. Record a precise `needs_validation` candidate as an alternative.
2. For a framing finding or a cache finding, name the two components. Name also the divergent parse or the divergent key. Use bounded local fixtures to confirm cross-request, cross-user, or private-response impact.
3. This rule applies to findings of these types:
   - token
   - MFA
   - passkey
   - account-link
   - recovery
   - API-key
   - mTLS

   Cite the verification line. Cite also the missing binding. The missing binding is one of these types:
   - principal
   - session
   - resource
   - origin
   - audience
   - action
   - assurance

   Prove that the server accepts the invalid transition or the invalid credential.
4. For CSRF, name these items:
   - the ambient credential
   - the route that changes state
   - the shape of the accepted cross-site request
   - the browser cookie policy
   - the missing effective check

   Read-only actions do not qualify. Routes that require a non-ambient bearer token do not qualify.
5. Verify the framework defaults and the library defaults. If the version or the configuration is unknown, then use `needs_validation`. Do not change an unverified critical claim into a confirmed finding of lower severity.
6. Return `confirmed` only with a complete source trace and an observable unauthorized identity, state, or disclosure. For `needs_validation`, name the missing fact. Name also the safe local check or the safe owner-observed check that resolves the missing fact.
