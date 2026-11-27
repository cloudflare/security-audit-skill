# Desktop, Mobile, and Local IPC Hunting

#### When to use this file

If the target is one of these items, then use this file:

- a desktop app or a mobile app
- a privileged helper
- an updater
- a local daemon
- a webview host
- a deep-link handler
- a browser native-messaging host
- a local IPC client or a local IPC server

The applicable attacker can be one of these items:

- a downloaded document
- remote web content
- another local app
- another OS user
- a sandboxed process
- a lower-privilege account

State the initial capability of the attacker. Do not think that all local users are equivalent.

Use `CLIENT-SIDE.md` for browser-side webview behavior. Use `MEMORY-SAFETY-AND-BINARY.md` for native memory safety and loader safety. Use `SUPPLY-CHAIN-AND-RELEASE.md` for update authenticity.

## Core discipline (include in every agent prompt for this domain)

```
- Identify the realistic attacker: a local attacker or a remote-content attacker. The attacker can be another app, another OS user, a sandboxed child, an untrusted document, or a remote origin. Self-harm in the same account and with the same authority is not a boundary violation.
- Paths, process names, bundle IDs, package IDs, and claimed sender fields are not peer authentication. For peer authentication, use OS peer credentials, code identity, capability handles, or protected channel state.
- The native bridge or the helper must authorize each operation and each final resource after it parses the input. If the attacker can influence an argument, then a trusted UI or a trusted broker does not make that argument trusted.
- If these items are pinned and visible, then they are real controls: OS sandbox, signing, entitlements, permissions, keychain ACLs, exported-component policy, prompt behavior.
- If you have source evidence and bounded local tests or bounded emulator tests, then use `confirmed`. If one of these facts is necessary but is not observable, then use `needs_validation`: signing, manifest merge, OS version, device policy, installer ACL, packaging.
```

## Deep-link, callback, and navigation attack classes (subagent_type: `general`)

**Custom-scheme and deep-link ambiguity**
Another app or another page can invoke a route that does one of these operations:

- The route mutates state.
- The route imports data.
- The route completes authentication.
- The route selects an account.

The route does not have a callback binding that is one-time and for the current session. Examine these items:

- URI normalization
- duplicate query fields
- how the code matches the scheme, the host, and the path
- the policy for an exported activity or an exported handler
- stale links and replayed links

**App and account handoff confusion**
A callback returns to the wrong installed app, profile, tenant, or pending transaction. The callback can be one of these types: OAuth, SSO, magic-link, invite, device pairing, passwordless, payment. Bind state to these items:

- the identity of the app that started the handoff
- the current session
- the account
- the provider
- the operation
- the expiry

**File-open and intent authority confusion**
One of these items triggers a privileged operation:

- an associated file
- a share intent
- a drag item or a drop item
- a pasteboard record or a clipboard record
- a notification action
- an open-file event

The app does not do a check of these items before the operation:

- the content type
- the sender trust, if applicable
- the current user intent
- the final target

## Webview and native-bridge attack classes (subagent_type: `general`)

**Navigation-origin to bridge confusion**
A remote frame or an attacker-controlled frame can reach a JavaScript/native bridge that is only for packaged content. Validate the origin at call time. Also validate the origin after each of these events: navigation, redirect, subframe creation, popup, error page, fallback page. URL-prefix checks and initial-load checks are not sufficient.

**Over-broad native bridge capabilities**
Through a generic bridge, web content can select these arbitrary items: files, commands, IPC methods, credentials, system actions. Examine these items:

- method allowlists
- normalized arguments
- user authority and tenant authority
- gesture requirements and confirmation requirements
- return-value disclosure

**Webview file and universal access**
Remote content can read app-local files, privileged custom schemes, or internal origins. The cause is that one of these items joins origins unexpectedly:

- file access
- universal access
- mixed content
- debug interfaces
- custom protocol handlers

If a restrictive setting is absent but no protected content is reachable, then the item is hardening.

## Local IPC and exported-component attack classes (subagent_type: `general`)

**IPC peer-authentication gaps**
One of these channels accepts a lower-trust peer:

- Unix sockets
- named pipes
- XPC
- Binder
- D-Bus
- native messaging
- RPC
- shared memory
- loopback listeners

The channel does not do a check of the OS credentials, the code identity, the sandbox token, or the channel ownership. A meaningful method or a meaningful disclosure must be behind the channel.

**Claimed principal versus channel identity**
The authenticated process or the authenticated channel belongs to one app or one user. But the request fields select another user, tenant, profile, or capability. Bind each method and each resource to the peer credential, not to a caller-declared identifier.

**Exported service, activity, receiver, or provider overreach**
A mobile component or a local automation endpoint is externally invokable. The component or the endpoint does an operation that is only for the app itself. Examine these items:

- final merged manifests
- intent filters
- the permission level and the signature level
- path grants
- alternate aliases

If the manifest status after packaging is unknown, then use `needs_validation`.

**IPC lifecycle and correlation confusion**
One of these items lets one peer answer, cancel, or reuse the operation of another peer:

- predictable request IDs
- reused handles
- stale channels
- inherited descriptors
- world-writable socket paths
- restart behavior

Examine the creation permissions and the cleanup of socket files, locks, ports, and shared mappings.

## Privileged-helper and local-file attack classes (subagent_type: `general`)

**Privileged helper as confused deputy**
A low-privilege caller can select one of these items without per-operation authorization: a privileged command, file, service, user, or system setting. Examine the helper rules for sudo, polkit, UAC, and XPC. Make sure that the helper independently validates normalized arguments.

**Install, update, and repair path trust**
A privileged installer or a privileged helper reads one of these items:

- manifests
- scripts
- packages
- symlinks
- working directories
- repair state

A lower-trust attacker can write to that item after authorization. Bind authorization to immutable content and to safe destination paths.

**Local file ownership and TOCTOU**
The app does a check of a file or a path. Then, during a privileged read or a privileged write, the app follows one of these changes: replacement, symlink, mount, case change, normalization change. Use descriptor-relative operations. Do a check of the final ownership. Use `MEMORY-SAFETY-AND-BINARY.md` only for how the app parses the file after the app opens it.

**Credential-store and local-secret boundary mismatch**
Another app, another profile, or another user with less authority can read one of these items:

- a keychain item or a keystore item
- a token file
- a backup
- a log
- a clipboard
- a notification preview
- a local config

If only the same intended OS account can read the plaintext, then the plaintext is not automatically a vulnerability. State the lower-trust reader and the credential power.

## Application-state and device-lifecycle attack classes (subagent_type: `general`)

**Account switch, logout, and device restore leakage**
One of these items stays after a logout or an account change and shows under a later account:

- cached data
- background tasks
- widgets
- notifications
- local databases
- webview storage
- biometric approvals

Examine the backup behavior, the restore behavior, and the multi-profile behavior.

**Pending-action and user-presence confusion**
This defect type applies to these items:

- a notification
- a widget
- a shortcut
- a share sheet
- a biometric prompt
- a deferred operation

One of these items does one of these operations:

- The item authorizes an action that is different from the displayed action.
- The item executes after expiry.
- The item uses the pending state of another profile.

Bind confirmation to the normalized action, the resource, the account, and the current foreground state.

## Universal moves (apply across the above)

- Enumerate each process, app component, local endpoint, URI scheme, file association, webview origin, and helper. For each item, record the OS identity, the runtime privilege, the caller, and the callable operation.
- Read the final packaging inputs: merged manifest, entitlements, installer rules, native-messaging registration, protocol handlers, and ACL creation. A downstream step can overwrite the source declarations.
- Validate with dummy profiles and non-sensitive local fixtures on an isolated machine or an isolated emulator. Do not interact with the apps of other users, the credentials of other users, or production services.

## Validation rules (apply before reporting ANY finding here)

1. Name these items:
   - the initial capability of the attacker
   - the OS principal or the app principal that the attacker crosses
   - the entry channel
   - the accepted argument or the accepted state
   - the unauthorized operation or the unauthorized disclosure
2. Do a check of each applicable control of these types: OS sandbox, peer credential, signing, entitlement, permission, user-consent, installer. If a packaging fact or a runtime fact is unknown, then use `needs_validation`.
3. For a webview bridge, cite both the navigation and origin control and the privileged native sink. For IPC, cite the peer authentication and the per-resource authorization. For a helper, do a check of the final normalized destination.
4. Keep local tests bounded. Use dummy content and dummy accounts. After you prove the boundary result, stop. Do not extend the proof into persistence or into broader system modification.
5. If the chain of source evidence and local evidence is not complete, then do not return `confirmed`. With `needs_validation`, return the exact necessary fact: OS, manifest, signing, ACL, or device-lifecycle.
