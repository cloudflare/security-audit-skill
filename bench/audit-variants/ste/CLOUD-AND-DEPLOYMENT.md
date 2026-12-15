# Cloud and Deployment Hunting

#### When to use this file

If the repository defines one or more of these items, then use this file:

- cloud identity
- infrastructure
- containers
- Kubernetes
- service mesh
- serverless functions
- edge workers
- ingress
- object storage
- managed services
- environment-specific configuration

This domain asks one question. Does each deployed component receive these intended items?

- identity
- isolation
- network reachability
- secrets
- policy

The source frequently shows the intent and not the live fact. Thus, separate the source-confirmed defects from the items that need deployment validation.

Use `SUPPLY-CHAIN-AND-RELEASE.md` for build trust and promotion trust. Use `WEB-PROTOCOL-AND-AUTH.md` for HTTP proxy semantics. Use `DATA-ISOLATION-AND-LIFECYCLE.md` for the tenant scope of a data store.

## Core discipline (include in every agent prompt for this domain)

```
- Do not infer a live exposure from a manifest alone. Identify the environment that uses the manifest. Identify the defaults or the overlays that change the manifest. Identify if the source path is active.
- Map the identity of each workload to specific operations and to specific resources. If lower-trust input cannot reach an unauthorized action, then a broad policy is not a defect.
- These items are real boundaries:
  - ingress
  - proxies
  - service mesh
  - metadata services
  - admission policy

  If the configuration and the attachment of a control are not visible, then do not count the control.
- A secret reference is not a secret disclosure. Require a lower-trust reader, output, artifact, log path, or unsafe fallback.
- Use `confirmed` for an active configuration in the repository. Also use `confirmed` for a local validation of a render or of a policy. If one of these items needs owner observation, then use `needs_validation`:
  - account policy
  - network attachment
  - runtime admission
  - hosted metadata
  - drift
```

## Workload identity and IAM attack classes (subagent_type: `general`)

**Workload identity overreach**
The identity of one of these items can act on a target that is outside its role:

- workload
- pod
- function
- edge worker
- node

The target is a tenant, an account, a resource, or an API. Untrusted request input or untrusted job input selects that target. Examine these items:

- cloud policy conditions
- resource patterns
- service-account attachment
- namespace mapping
- fallback credentials

**Cross-account or cross-tenant role confusion**
One of these items accepts an identity claim:

- role assumption
- external IDs
- token exchange
- workload federation
- resource policies

The identity claim is not bound to one of these intended items:

- source account
- audience
- repository
- namespace
- workload

Identify the trust policy and also the caller-controlled claim.

**Application authorization delegated to cloud metadata**
An application trusts one of these caller-supplied items:

- identity headers
- tags
- labels
- account IDs
- resource metadata

The application does not make sure that the items came from the cloud control plane or from a trusted proxy. Cloud IAM and application authorization are separate checks.

## Ingress, network, and control-plane attack classes (subagent_type: `general`)

**Unexpected service or management-plane reachability**
One of these items exposes an API to a lower-trust network:

- ingress
- service
- listener
- security group
- load-balancer annotation
- port mapping
- server bind

The exposed API is one of these types:

- admin API
- debug API
- metrics API
- node API
- control-plane API
- internal API

If only network controls are absent, then the status is `needs_validation`. A repository-controlled public route to a sensitive handler can be `confirmed`.

**Trusted-proxy and mesh identity bypass**
A backend accepts a forwarded identity, an mTLS subject, or authorization metadata from peers that are outside the intended ingress or sidecar. In a second case, an alternate port and a health path or a legacy path bypass the mesh. Examine the header strip behavior, the peer reachability, and the fail-open behavior for an absent proxy.

**Metadata and internal-service reachability**
An untrusted URL, destination, or protocol selection reaches a target with workload credentials. The target is instance metadata, container metadata, a control-plane socket, or an internal API. Use `ATTACK-CLASSES.md` to follow how the code parses a URL and handles a redirect. Here, identify the deployed network boundary, the metadata-version boundary, and the identity boundary.

## Container and orchestration attack classes (subagent_type: `general`)

**Host or control-plane capability exposure**
A lower-trust workload can select one of these items:

- privileged mode
- capabilities
- host namespaces
- host paths
- device mounts
- container runtime sockets
- service-account tokens

The selected item crosses into node authority or control-plane authority. If no reachable operation crosses that boundary, then the absence alone of seccomp or of a read-only filesystem is only a hardening item.

**Admission and policy path inconsistency**
One deployment path enforces a policy for one of these items:

- image identity
- namespace
- resource
- secret
- privilege

An alternate path does not enforce that policy. The alternate path is one of these types:

- controller path
- job path
- upgrade path
- restore path
- compatibility path

Identify the alternate path and the deployed object that results.

**Namespace and label trust confusion**
A policy of one of these types trusts an item that a lower-trust principal can set:

- network policy
- admission policy
- secret policy
- workload-identity policy

The item is a label, an annotation, a name, or a namespace. Identify who controls the selectors. Identify the authority that a match grants. Compare these two results.

## Configuration and secret lifecycle attack classes (subagent_type: `general`)

**Security-control precedence drift**
One of these items disables a security control in a deployed environment:

- development values
- chart defaults
- environment variables
- command-line flags
- feature gates
- sidecar injection
- per-region overlays

The disabled security control is one of these controls:

- authentication
- transport security
- tenant scope
- audit policy

Render the final configuration for each maintained deployment. Do not render only the base file.

**Secret exposure across workload boundaries**
Secrets go into one of these locations:

- logs
- crash reports
- process arguments
- shared environment
- broad volumes
- build outputs
- service discovery
- read APIs

A second workload or a second tenant can access that location. Examine the secret type and the secret authority. A public endpoint or a key ID is not a credential.

**Credential renewal and outage fallback**
A failure to mount, refresh, rotate, or revoke a workload credential causes one of two results. In the first result, stale credentials stay active. In the second result, the application accepts a lower-trust identity mode. Examine the startup behavior, the readiness behavior, the reconnect behavior, and the cached-client behavior.

## Managed storage, events, and edge attack classes (subagent_type: `general`)

**Object and signed-URL policy confusion**
One of these items does not bind a property:

- bucket policy
- container policy
- object keys
- CDN origins
- signed URLs

The property is one of these properties:

- principal
- operation
- object namespace
- audience
- expiry

Examine the list operations, the version operations, and the write paths. Also examine the read operations.

**Event-source identity confusion**
A function or a worker trusts event body fields as the source identity. The function or the worker does not validate all of these items:

- provider-signed envelope
- subscription or topic
- account
- region
- replay state

Compare the push path, the pull path, the retry path, and the dead-letter path.

**Edge/runtime boundary mismatch**
An edge runtime or a serverless runtime assumes one of these items:

- secret
- API
- filesystem
- isolation
- tenant policy

The assumed item is different from the item in the origin runtime. A fallback to the origin changes the authority or the cache behavior. Identify the configuration that selects each path.

## Universal moves (apply across the above)

- Render each maintained environment. Make a matrix of these items:
  - external port
  - workload identity
  - network peers
  - mounted secrets
  - cloud resources

  Each difference must have an explanation from an owner or from a policy.
- Follow a lower-trust request, object, label, or event into the cloud policy. Show the workload credential that does the final operation. Show the condition that must scope that operation.
- Compare these paths:
  - normal deploy path
  - migration path
  - restore path
  - node maintenance path
  - failover path
  - local path or emulator path

  Examine the behavior for an unavailable service of one of these types:
  - mesh service
  - admission service
  - identity service
  - secret service
  - policy service

## Validation rules (apply before reporting ANY finding here)

1. Identify the active source path and the effective deployment object. If you cannot identify them, then use `needs_validation`. Also write which rendered manifest or which owner-observed attachment is absent.
2. Identify each of these items:
   - the lower-trust caller or the lower-trust workload
   - the cloud identity or the application identity
   - the controllable selector
   - the affected resource
   - the unauthorized operation or the unauthorized disclosure
3. Examine the provider defaults and the orchestrator defaults at the pinned version. Do not assume a public IP, a reachable metadata service, a permissive firewall, or an absent admission attachment.
4. Local validation can do these tasks:
   - render templates
   - evaluate policy
   - examine container namespaces or user namespaces in an isolated fixture
   - run an emulator with dummy identities

   Do not probe live endpoints. Do not change shared cloud resources.
5. If you do not have a complete active source trace and a concrete boundary result, then do not return `confirmed`. With `needs_validation`, return the exact observation that is necessary. The observation is of one of these items:
   - deployed policy
   - identity attachment
   - overlay
   - network
   - drift
