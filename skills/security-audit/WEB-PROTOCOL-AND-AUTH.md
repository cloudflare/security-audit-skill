# HTTP-Protocol and Authentication Hunting
Signals: session, cookie, oauth, oidc, saml, jwt, csrf, xsrf, webauthn, passkey, mfa, totp, password, login, logout, redirect_uri, set-cookie, bearer, api[-_]?key, api[-_]?token, *captcha, turnstile, permit_?all, allow_?anonymous, request_?matchers
Path signals: auth, login, session, oauth, saml, sso, cookie, csrf, token, security

#### When to use this file

Reach for this file when the target speaks HTTP at a parsing, caching, browser-authentication, or identity boundary: web applications, APIs, reverse proxies, CDNs, gateways, custom HTTP servers, and services implementing sessions, JWT, OAuth/OIDC, SAML, password recovery, MFA, passkeys, API keys, or mTLS. Use this with `ATTACK-CLASSES.md`: access-control review asks whether a principal may perform an operation; this file asks whether the HTTP or identity layer can confuse which principal, request, assurance level, or token the operation belongs to.

Pick classes from Phase 1. Split a large target into request framing and cache policy, browser authentication, federated identity, strong authentication and recovery, service credentials, and session lifecycle. A single server behind an unobserved managed proxy has little source-confirmable smuggling surface; a proxy or custom parser has much more.

## Core discipline (include in every agent prompt for this domain)

```
- Framing and cache findings require two interpretations of the same request, response, or key. Name both components and the exact normalized value on each side.
- For every credential, find the signature or secret verification and every binding required for its role: issuer, audience, origin, RP, client, session, principal, resource, assurance, expiry, and one-time state.
- Host, Forwarded, X-Forwarded-*, Origin, Referer, redirect targets, callback state, and request-derived URLs are trust decisions. Trace each to the affected identity or response.
- A missing header, cookie attribute, MFA prompt, or rate limit is not a finding alone. Require an accepted invalid request, cross-principal impact, assurance downgrade, or credential disclosure.
- Classify `confirmed` only from complete source evidence and bounded local request/token tests. Use `needs_validation` when proxy, IdP, browser, certificate, secret, or deployed configuration is required but not visible.
```

## HTTP framing and cache attack classes (subagent_type: `general`)
Signals: cache, etag, vary, forwarded, chunked, smuggl, hostname, proxy, cdn, surrogate, transfer_encoding, content_length

**Request framing and desynchronization**
Front end and back end disagree on request length or header normalization. Review multiple `Content-Length` values, `Transfer-Encoding`, HTTP/2 or HTTP/3 downgrade, header-name normalization, forbidden connection headers, and CR/LF conversion. Confirm which bytes one component assigns to a request and which bytes its peer assigns to the next request.

**Web cache poisoning through unkeyed input**
A request value changes cached content or security-relevant headers but is absent from the cache key. Compare cache key construction with every response variant, including forwarded host/scheme, selected cookies, query normalization, language/device headers, and authorization state. The same applies to every reused result: proxy cache, framework static or incremental render, memoization, query-result cache. List each input that the producer read, including host, cookies, role, and conditional headers: each is in the key, or the result is not reused. Can a client header change how the cache treats a stored entry?

**Cache deception and private-response caching**
Cache routing treats a private dynamic path as a public static asset, or caches a response whose identity and authorization inputs are missing from policy. Compare edge cacheability with application route parsing, suffix/path-parameter normalization, and response cache directives. When a proxy merges or reuses work between clients (coalesced fetches, pooled upstream connections, shared streams), can one client get a response made for another? A response to a request with credentials must not go to a coalesced waiter, and a connection must close after an upstream error before reuse.

**Host and forwarded-header trust**
Untrusted host/proxy metadata determines absolute URLs, tenant routing, callbacks, reset links, cache keys, or the client address used by authorization. Confirm who can supply the header and whether trusted ingress removes client-provided copies. Name the component that sets or overwrites each such value, and the request types on which it does not. Is every spelling that a later component reads as the same name removed too (case, `_` for `-`, duplicates)? Does the code verify the signed assertion, or read a plain value next to it?

**Response-header injection**
Untrusted data reaches `Location`, `Set-Cookie`, CSP, or another response header with unsafe control characters or normalization. Verify framework rejection before reporting and require a security-relevant response change.

## Routing and body-parser agreement attack classes (subagent_type: `general`)
Signals: normaliz, rewrite, authority, multipart, boundary, uri, matcher, middleware

**Path normalization and route-selection confusion**
Path-based policy in middleware, proxy rules, or WAF matchers, compared with the router: percent-decoding count, encoded slash and backslash, dot segments, duplicate slashes, case, trailing slash, matrix parameters. Policy must be evaluated on the canonical route that the dispatcher selects; ambiguous encodings must be rejected.

**Request-target and routing authority confusion**
Every source of request authority: absolute-form target, Host, `:authority`, CONNECT target, scheme, and default port. Duplicate or conflicting values must be rejected. Routing, policy, and the forwarded request must use one canonical authority, with userinfo and IPv6-literal forms parsed the same way at each hop.

**Multipart and body-format agreement**
Multipart and dual-format body handling at the gateway, middleware, and handler: validation and storage must use the structured result of one strict parser. Duplicate part names, conflicting filename parameters, malformed boundaries, field-versus-file ambiguity, and content types outside the accepted set are rejected.

## Authentication-coverage attack classes (subagent_type: `general`)
Signals: anonymous, permit_all, public_path, public_route, whitelist, allowlist, skip_auth, no_auth, unauthenticated, login_required, skip_before_action, exclude_path, request_matchers, before_request, middleware, guard, actuator

**Public-path allow-list matching**
Middleware and gateway rules that skip authentication for listed public paths must match exact segments of the canonical path that the router dispatches. A raw, prefix, suffix, or unanchored match lets `/public/../admin`, `/admin;.css`, `/admin%2f`, a trailing slash, a case change, or double encoding skip authentication and reach a protected handler.

**Routes outside the authentication layer**
Compare where each route registers with where authentication applies. A route outside the protected group, before the middleware where order counts, in a fallback or catch-all handler, or on a management, metrics, or debug port has no authentication. Authentication must be the default, with explicit public exceptions (Spring `web.ignoring()`, DRF `AllowAny`, a rule for one HTTP method only). Report a named route that reaches a protected operation without authentication, not the pattern alone.

## Browser-session attack classes (subagent_type: `general`)
Signals: session, cookie, csrf, xsrf, samesite, httponly, logout, fixation, captcha, recaptcha, hcaptcha, turnstile, siteverify

**Ordinary CSRF**
A browser sends ambient credentials to a state-changing endpoint that accepts a cross-site request without an effective anti-CSRF token, same-site request binding, or strict Origin/Referer validation. Inventory every cookie-authenticated mutation, including form, JSON-like, multipart, method-override, and legacy routes. SameSite is effective only for the cookie and browser contexts actually used; login CSRF and cross-site subresource requests can have different requirements.

**Session fixation and invalidation**
Session identifiers are not rotated on login, account switch, MFA completion, impersonation, or other privilege changes, or remain valid after logout, password change, revocation, and account disable. Check server sessions, refresh tokens, signed cookies, websocket state, cache copies, and fallback endpoints.

**Cookie scope and transport**
A sensitive cookie has an over-broad `Domain` or `Path`, can cross an insecure transport, or conflicts with a sibling cookie that another component selects differently. Bare missing flags remain hardening notes unless a realistic less-trusted origin, network position, or browser path can gain or replace the credential.

**Challenge-token verification**
A CAPTCHA or bot-challenge token is checked only in the browser, or the server accepts it without a call to the verification API with its secret. The server must check the result, the expected action and hostname, single use, and expiry, and must reject the request when the verification fails or does not answer.

## Federated-identity attack classes (subagent_type: `general`)
Signals: oauth, oidc, saml, jwt, jwks, claim, assertion, idp, issuer, audience, nonce, callback, redirect_uri

First establish role. Authorization-server controls such as redirect allowlisting and code issuance do not belong to a relying-party client. Verification and binding defects belong to the component consuming the artifact.

**JWT verification and claim binding**
Check signature verification, server-pinned algorithm and key source, then `exp`, `nbf`, `aud`, and `iss`. Review `kid`, `jku`, and `x5u` as untrusted key selectors, duplicate/header normalization, and decode-without-verify paths. A valid token for another service is invalid here even when signed by a trusted issuer.

**OAuth/OIDC request and callback binding**
Validate exact `redirect_uri` ownership where the target is the authorization server; session-bound `state`; PKCE and authorization-code binding where applicable; ID-token issuer/audience/signature/nonce; and selected-IdP binding in multi-provider flows. Compare initial callback, retry, mobile/deep-link, and account-link routes.

**SAML signed-object and assertion binding**
Ensure the element whose signature is validated is the element used as identity. Review unsigned/fallback paths, safe XML parser configuration, canonicalization differences, and freshness/binding fields such as validity windows, audience/recipient, request correlation, and replay state.

## MFA, passkey, and account-transition attack classes (subagent_type: `general`)
Signals: mfa, totp, otp, passkey, webauthn, fido, authenticator, aaguid, recovery, enroll, step_up, attest, posture, device

**MFA enrollment and assurance downgrade**
Enrollment, replacement, disablement, recovery-code generation, trusted-device creation, and fallback login require the intended prior assurance. Check that a valid first factor cannot enroll or replace the second factor without policy-required fresh authentication, and that disabled or stale factors stop authorizing sessions.

**Step-up binding and bypass**
A successful challenge upgrades the wrong session, account, tenant, action, or API request, or an alternate route omits the assurance check. Bind the challenge to principal, current session, assurance target, operation or resource when required, expiry, and one-time completion. Compare UI, API, batch, recovery, and resumed-flow paths.

**WebAuthn and passkey verification**
At registration, bind challenge, RP ID, expected origin, credential, user/userHandle, algorithm, and policy-required user verification to the initiating session. At authentication, verify challenge, RP/origin, credential membership, signature, and intended user presence/verification. Check account-discovery and linking flows for userHandle or credential-to-account confusion. Signature-counter handling is meaningful only when the product treats regressions as a clone signal.

**Account linking and identity collision**
Adding an IdP, passkey, email, phone, device, or external account to an existing account must require a current authenticated session, verified ownership of the new identity, policy-required step-up, and callback state bound to the account that initiated linking. Review unlink/relink and invite-acceptance paths for verified-identifier or tenant collisions.

**Password reset and broader recovery**
Recovery tokens, support/admin recovery, backup codes, device migration, and email or phone change often become the weakest authentication path. Verify token randomness, user/action binding, expiry, one-time state, rate/accounting controls, delivery URL trust, and invalidation of prior tokens and sessions. Different responses that only reveal public account existence are not automatically security findings.

**Device enrollment and attestation binding**
Device enrollment, attestation, and trusted-device checks: the server must verify the attestation issuer, a server-issued nonce, and possession of the device key, bind the device record to the enrolling session and account, and revoke it on account change. A client-declared device identifier or a copyable cookie is not proof. A fact that client software reports (device state, OS or app version, location, client type) is client input unless an attested key signs it. The policy must say so, and a server-side check must back it.

## API-key and mTLS attack classes (subagent_type: `general`)
Signals: apikey, api_key, api_token, permission, scope, grant, mtls, certificate, x509, tls, spiffe, client_cert

**API-key scope and resource binding**
A key authenticates to broader tenants, resources, actions, or environments than its server-side record grants, or request parameters override those bindings. Review key lookup, prefix/full-secret verification, type confusion between publishable and secret keys, scope checks, rotation, revocation caches, and bulk endpoints.

**Timing side channels in credential verification**
Comparisons of secret values (API keys, tokens, HMAC signatures, webhook signatures) use ordinary equality operators or early-exit comparisons that can leak information through timing. Prefer established constant-time comparison functions such as Node.js crypto.timingSafeEqual(), Python hmac.compare_digest(), or Go crypto/subtle.ConstantTimeCompare(). Consider length-mismatch handling and whether an attacker can observe meaningful timing differences.

**API-key exposure and unsafe transport**
Keys appear in client bundles, URLs, redirects, logs, error paths, build artifacts, or responses accessible to a lower-trust principal. A public identifier called a key is not a secret. Confirm key type and the authority gained by disclosure.

**mTLS peer and application-identity confusion**
A process trusts client-certificate identity headers from any network peer, verifies a chain but maps attacker-influenceable subject text to an account incorrectly, or accepts a certificate for the wrong trust domain, extended usage, audience, or validity policy. Where a trusted proxy terminates mTLS, verify only that proxy can connect, it removes incoming identity headers, and the backend binds the sanitized identity to the request. When one certificate, session cache, or ticket key serves several hosts, tenants, or protocols, can a session made for one be used for another? The TLS server name must bind to the host and tenant that the request then selects, also on resumption.

**Certificate lifecycle fallback**
Expired, revoked, missing, or renewal-failed certificates cause silent fallback to bearer-only or anonymous operation, or long-lived pooled connections retain authorization after revocation. Missing deployment revocation data makes the result `needs_validation`; an in-repo fail-open branch is source-confirmable.

## More attack classes (subagent_type: `general`)

**Media-type, version, and method-override interpretation**
Signals: content_type, api_version, media_type, accept, method_override
Media type, API-version selectors in path, header, or query, and method-override inputs. Validator, authorization layer, and handler must derive the same parser, schema version, and method from one request; absent, duplicate, or unregistered values must be rejected, not sent to a default or legacy parser.

**Sender-constrained token and proof binding**
Signals: dpop, jkt, cnf, proof, sender_constrained
Verifiers of sender-constrained tokens and signed requests: the proof must verify under the key bound in the token and cover the method, the target URI as this server sees it, freshness, and a one-time identifier. No route may accept the same token as plain bearer.

**Account lifecycle and identifier reassignment**
Signals: deprovision, scim, deactivat, offboard, reassign
Disable, delete, deprovision, merge, restore, and identifier-reassignment handlers, including directory-sync endpoints: one transaction must revoke every password, key, factor, trusted device, session, external-subject link, and membership of the account, and a released email, username, or subject must not resolve to old credentials.

**Replayable credential rotation and verifier caches**
Signals: refresh_token, rotat, reuse, token_family
Refresh handlers, login verifiers, and authentication-result caches: a refresh token must be single-use with atomic rotation and family revocation on reuse; a stored hash must never be accepted as the proof; a cache entry must be keyed on the full credential and target.

**Password set and verify path consistency**
Signals: password, bcrypt, argon2, scrypt, pbkdf2
Every path that sets or checks a password (registration, change, administrative reset, import, legacy-hash migration): each must apply the same server-side policy, normalization, and length handling, require the current password or fresh proof for a change, and reject default or blank values.

**Attempt counters and lockout abuse**
Signals: attempt, lockout, brute, failed_login
Attempt counters on login, one-time code, recovery-code, and key checks: the limit must be keyed on server-derived account and client values, shared by every route that verifies the same secret, and not reset by a new challenge. A lockout must not let a third party deny the owner indefinitely.

**Cookie integrity**
Signals: cookie, signed_cookie, unsign, hmac, tamper
Cookies that carry identity, role, tenant, or assurance: the value must be an opaque reference to a server-side session, or carry an integrity tag made with a server-held key and verified before any field is read. A client-readable identifier alone must not select the account.

**Invite, referral, and transfer acceptance**
Signals: invit, referr, transfer, ownership
Invite, referral, and ownership-transfer acceptance handlers: acceptance must recheck that the issuer still holds authority, take recipient, role, and target from the stored artifact and not from request fields, reject self-referral, enforce expiry, and consume the artifact once in the same transaction.

**Certificate path and service-identity validation**
Signals: x509, verify_peer, insecure_skip_verify, reject_unauthorized, trust_store, hostname
Custom certificate verification callbacks, trust-store loading, and hostname matchers in every client: the platform validator must build the path against the intended anchors and purpose, the name checked must be the original connection target, and a pooled connection must not serve a different name.

**TLS profile and downgrade**
Signals: tls, ssl, cipher, min_version, starttls
TLS context construction and protocol-upgrade code on each client and server: one central profile must set the minimum version and cipher list, fail closed when an upgrade is refused or stripped, never retry in plaintext, and accept early data only for operations marked replay-safe.

**Device identity lifecycle**
Signals: device, factory_reset, claim, serial_number, provision
Device enrollment, claim, factory-reset, and ownership-transfer handlers: bootstrap credentials must be unique per device, single-use, and not derived from a serial number or address; reset must erase keys and bindings; the registry must revoke the previous owner's credentials in the same transaction.

**Method override and verb-routing confusion**
Signals: method_override, http_method, verb, allowed_methods
Method-override headers, query or body fields, and HEAD, OPTIONS, or unknown-method fallback: find where the effective method is fixed. Authorization, CSRF, cache, and gateway rules must use the same final method as the handler; overrides must be disabled or applied before every policy check.

**HTTP version translation boundary**
Signals: h2c, http2, http3, quic, pseudo, trailer
H2/H3-to-H1 translators, h2c upgrade, and cross-version retry paths: pseudo-header count and order, connection-specific fields, trailers, and control characters in field names and values. The translator must validate, then rebuild the downstream message from parsed fields; forbidden fields and characters must be rejected before dispatch.

**Server-generated redirect target**
Signals: redirect, location, trailing_slash, canonical
Redirects that the server or proxy generates with no redirect parameter (trailing-slash, canonical-host, scheme upgrade, locale, login return): trace request path and host into `Location`. The target must use a configured authority, must not begin with `//` or `/\`, and must be validated with the parser that clients use.

**Cache variant and content-negotiation confusion**
Signals: vary, negotiat, revalidat, not_modified, accept
Cache handling of `Vary`, `Accept-*`, encoding, locale, and device selectors, and the merge of 304 revalidation metadata. Each selector that the origin uses to choose a representation must be in the key in one normalized form; a 304 must update only the variant that it validates.

**Range, compression, and partial-response identity**
Signals: range, content_range, partial, gzip, brotli, compress
Range and partial-content handling in a cache or proxy that also compresses or transforms: 206 storage, range merge, validators, encoded versus decoded offsets. Partial objects must be keyed and merged under one representation identity (encoding and strong validator); a stored 206 must never answer a full-response lookup.

**State change on an exempt method**
Signals: csrf, exempt, safe_methods, ignore_methods
Routes registered for GET, HEAD, or OPTIONS, and the methods that the request-forgery middleware exempts: list each one whose handler writes state, sends a message, or changes the session. Each such route must use an unsafe method or carry the same token or origin check as its siblings.

**Same-site sibling origin**
Signals: samesite, same_site, cookie_domain, subdomain
Cookie Domain and SameSite attributes on routes that have no token or Origin check: SameSite does not stop a request from another origin of the same site. Where sibling hosts can hold less-trusted content, each mutation must have a session-bound token or an exact Origin comparison.

**Token binding and check position**
Signals: csrf, xsrf, antiforgery, token_header, synchronizer
The token check itself: where the expected value comes from and where the check runs. The token must be bound to the caller's session, an absent or empty token must fail, and the check must run after method override and body parsing select the final handler.

**Ambient authority other than cookies**
Signals: basic_auth, authenticate, client_cert, ntlm, kerberos
Browser-reachable routes authenticated by HTTP authentication, a client certificate, or network position instead of a cookie: the browser attaches these to cross-site requests too. Each state-changing route must require a session-bound token or an exact Origin check, as the cookie-authenticated routes do.

**Cookie-compared token**
Signals: double_submit, csrf_cookie, xsrf_cookie, cookie
Token schemes that compare a request field with a cookie value: a party that can write a cookie for the parent domain supplies both values. The cookie value must be signed with a session-bound key, or the expected value must come from server-side session state.

**Content type as the only defence**
Signals: content_type, urlencoded, multipart, body_parser, text_plain
Body parsers on state-changing routes: which content types reach the JSON or form decoder. A route that relies on a JSON-only body as its defence must reject form, multipart, and text content types before decoding. Lenient content-type handling removes that defence.

**Pre-session login and link routes**
Signals: login, sso, link_account, magic_link, account_link
Login, single-sign-on callback, and account-link routes that run before a session exists: a forged request there binds the browser to an account that another party chose. Each must check a pre-session token or state value bound to this browser before it sets the session.

**Server-side fetch behind a browser action**
Signals: server_action, loader, image_proxy, og_image, fetch
Server actions, rendering loaders, image and link proxies, and backend-for-frontend routes that fetch a URL from the browser: the server must apply its own destination policy, resolve relative values against a fixed base and not request headers, and attach server credentials only to fixed backends.

## Universal moves (apply across the above)

- Walk issue → store → transmit → consume → refresh → revoke for every credential and challenge. Compare normal, error, retry, migration, legacy, and account-switch paths.
- Enumerate every door to the same identity and every route to the same sensitive operation. The effective policy is the weakest parallel path, not the most polished UI.
- Diff parser, proxy, router, cache, and application normalization side by side. For local validation, feed identical bounded request fixtures into each component rather than sending traffic to a live deployment.
- For recovery and linking, draw the account before/after graph. Each edge must name the current principal, proof of the new identity, required assurance, callback/session binding, and revocation effect.

## Validation rules (apply before reporting ANY finding here)

1. Apply a source-visibility gate. Proxy chains, edge cache keys, IdP policy, certificate trust, browser cookie behavior, secrets, and deployed auth modes may be outside the repository. Record a precise `needs_validation` candidate instead of asserting missing infrastructure behavior.
2. For framing and cache findings, name both components and the divergent parse/key. Confirm cross-request, cross-user, or private-response impact with bounded local fixtures.
3. For token, MFA, passkey, account-link, recovery, API-key, and mTLS findings, cite the verification line and missing principal/session/resource/origin/audience/action/assurance binding. Prove the server accepts the invalid transition or credential.
4. For CSRF, name the ambient credential, state-changing route, accepted cross-site request shape, browser cookie policy, and missing effective check. Read-only actions and routes requiring a non-ambient bearer token do not qualify.
5. Verify framework and library defaults. If version or configuration is unknown, use `needs_validation`; do not turn an unverified critical claim into a lower-severity confirmed finding.
6. Return `confirmed` only with a complete source trace and observable unauthorized identity, state, or disclosure. For `needs_validation`, name the missing fact and safe local or owner-observed check that resolves it.
