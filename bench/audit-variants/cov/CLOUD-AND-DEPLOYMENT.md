# Cloud and Deployment Hunting

#### When to use this file

Reach for this file when the repository defines cloud identity, infrastructure, containers, Kubernetes, service mesh, serverless functions, edge workers, ingress, object storage, managed services, or environment-specific configuration. This domain asks whether deployed components receive the intended identity, isolation, network reachability, secrets, and policy. Source often expresses intent rather than live fact, so separate source-confirmed defects from deployment validation needs.

Use `SUPPLY-CHAIN-AND-RELEASE.md` for build and promotion trust, `WEB-PROTOCOL-AND-AUTH.md` for HTTP proxy semantics, and `DATA-ISOLATION-AND-LIFECYCLE.md` for data-store tenant scope.

## Core discipline (include in every agent prompt for this domain)

```
- Do not infer a live exposure from a manifest alone. Establish which environment consumes it, what defaults or overlays modify it, and whether the source path is active.
- Map each workload's identity to specific operations and resources. Broad policy is a finding only when lower-trust input can reach an unauthorized action.
- Ingress, proxies, service mesh, metadata services, and admission policy are real boundaries, but only count a control when its configuration and attachment are visible.
- Secret references are not secret disclosure. Require a lower-trust reader, output, artifact, log path, or unsafe fallback.
- Use `confirmed` for active in-repo configurations and local rendering/policy validation. Use `needs_validation` for account policy, network attachment, runtime admission, hosted metadata, or drift that needs owner observation.
```

## Workload identity and IAM attack classes (subagent_type: `general`)

**Workload identity overreach**
A workload, pod, function, edge worker, or node identity can act on tenants, accounts, resources, or APIs beyond its role, and untrusted request or job input selects that target. Review cloud policy conditions, resource patterns, service-account attachment, namespace mapping, and fallback credentials.

**Cross-account or cross-tenant role confusion**
Role assumption, external IDs, token exchange, workload federation, or resource policies accept identity claims not bound to the intended source account, audience, repository, namespace, or workload. Establish both trust policy and caller-controlled claim.

**Application authorization delegated to cloud metadata**
An app trusts caller-supplied identity headers, tags, labels, account IDs, or resource metadata without verifying they came from the cloud control plane or a trusted proxy. Cloud IAM and application authorization are separate checks.

## Ingress, network, and control-plane attack classes (subagent_type: `general`)

**Unexpected service or management-plane reachability**
An ingress, service, listener, security group, load-balancer annotation, port mapping, or server bind exposes an admin, debug, metrics, node, control-plane, or internal API to a lower-trust network. Missing network controls alone are `needs_validation`; a repository-controlled public route to a sensitive handler can be `confirmed`.

**Trusted-proxy and mesh identity bypass**
A backend accepts forwarded identity, mTLS subject, or authorization metadata from peers outside the intended ingress/sidecar, or an alternate port and health/legacy path bypasses the mesh. Verify header stripping, peer reachability, and fail-open behavior when the proxy is absent.

**Metadata and internal-service reachability**
An untrusted URL, destination, or protocol selection reaches instance/container metadata, control-plane sockets, or internal APIs with workload credentials. Trace URL parsing and redirect handling under `ATTACK-CLASSES.md`; here establish deployed network, metadata-version, and identity boundaries.

## Container and orchestration attack classes (subagent_type: `general`)

**Host or control-plane capability exposure**
A lower-trust workload can select privileged mode, capabilities, host namespaces, host paths, device mounts, container runtime sockets, or service-account tokens that cross into node/control-plane authority. Bare absence of seccomp or read-only filesystem is hardening unless a reachable operation crosses that boundary.

**Admission and policy path inconsistency**
One deployment route enforces image identity, namespace, resource, secret, or privilege policy while another controller, job, upgrade, restore, or compatibility path does not. Confirm the alternate route and resulting deployed object.

**Namespace and label trust confusion**
Network, admission, secret, or workload-identity policy relies on labels, annotations, names, or namespaces that a less-trusted principal can set. Compare who controls selectors with what authority matching grants.

## Configuration and secret lifecycle attack classes (subagent_type: `general`)

**Security-control precedence drift**
Development values, chart defaults, environment variables, command-line flags, feature gates, sidecar injection, or per-region overlays disable authentication, transport security, tenant scoping, or audit policy in a deployed environment. Render the final configuration for each maintained deployment, not just the base file.

**Secret exposure across workload boundaries**
Secrets enter logs, crash reports, process arguments, shared environment, broad volumes, build outputs, service discovery, or read APIs accessible to another workload or tenant. Check secret type and authority; a public endpoint or key ID is not a credential.

**Credential renewal and outage fallback**
Failure to mount, refresh, rotate, or revoke a workload credential causes stale credentials to remain active or an app to accept a less trusted identity mode. Review startup, readiness, reconnect, and cached-client behavior.

## Managed storage, events, and edge attack classes (subagent_type: `general`)

**Object and signed-URL policy confusion**
Bucket/container policy, object keys, CDN origins, or signed URLs fail to bind principal, operation, object namespace, audience, or expiry. Review list/version operations and write paths as well as reads.

**Event-source identity confusion**
A function or worker trusts event body fields as source identity without validating provider-signed envelope, subscription/topic, account, region, and replay state. Compare push, pull, retry, and dead-letter paths.

**Edge/runtime boundary mismatch**
An edge or serverless runtime assumes a secret, API, filesystem, isolation, or tenant policy that differs from the origin runtime, and fallback to origin changes authority or cache behavior. Confirm which configuration selects each path.

## More attack classes (subagent_type: `general`)

**Orchestrator RBAC rule and binding scope**
Look at every role, cluster role, and binding. Rules must name resources and namespaces without wildcards; bind, escalate, impersonate, token-create, secret-read, and workload-create verbs must not reach a lower-trust subject; a binding must not name subjects from another namespace or a broad group.

**Serverless binding authority**
Look at function and worker configuration for each environment, and at code that picks a binding or stateful-object name from request input. Each function must hold only the bindings it uses, preview environments must not bind production resources, and binding or object names must come from a server-side tenant map.

**Admission registration scope and failure policy**
Look at each admission webhook or policy registration: operations, resources, subresources, API versions, namespace selectors, failure policy. The policy must cover create and update, ephemeral and debug containers, every served version, and controller-created children, and must reject when the webhook is unreachable.

**Tenant context across control-plane hops**
Look at each hop of a control-plane operation: API, queue, operator or controller, provider call. The tenant or account must come from the authenticated context, travel unchanged, and be checked against the final resource. A shared operator must not resolve a tenant-authored cross-tenant reference with its own identity.

**Service-account selection and token audience**
Look at every place a workload spec, job template, or controller chooses a service account, and at every token request and token review. A lower-trust author must not select a more privileged service account. Tokens must be short-lived and audience-bound, and the receiver must check the audience.

**Secret reference resolution by an injector**
Look at injectors, operators, and binding APIs that resolve a secret name, path, or version from a template, annotation, or request. The resolver must check that the requesting workload or tenant may read that exact secret, and must not fetch it under its own broader identity.

**Service-binding callee trust**
Look at handlers that other functions reach through a service binding. The callee must authorize the end principal and tenant on each call and must not treat arrival over a binding as authority. A missing binding must fail closed, with no ambient-credential fallback.

**Key service boundary and key versions**
Key-service policies, key-version fields, and key caches: policy must name specific principals and operations, forbid export, and require an encryption context; new encryption must use only the active version; rotation and revocation must invalidate caches; deployed configuration must have no local-key or emulator fallback.

**Dangling DNS reference and zone configuration**
Look at every DNS record, delegation, and name-server setting declared in the repository. Alias and delegation targets must be resources the owner still declares, and teardown must delete the record before the resource. Zone transfer must be restricted to named secondaries. Unknown provider claimability is `needs_validation`.

**Origin reachable around the edge**
Look at each origin listener behind a CDN, filter, or gateway. Network rules, an authenticated pull, or private networking must admit only the edge, or the origin must repeat the edge's authentication, filtering, rate limits, and logging. The default virtual host must deny unknown names.

**Visibility and sharing settings as code**
Look at visibility and sharing settings declared as code for registries, repositories, CI artifacts and logs, organizations, and tenants. Defaults must be private; public links, guest grants, and application grants must be explicit and expiring. Web roots must not serve backups, dumps, version-control directories, or directory listings.

**Listener transport profile**
Look at the TLS block of every listener and ingress, including alternate ports and both address families. Each must set a minimum protocol version and cipher policy, redirect plaintext, send strict-transport headers where suitable, and require client certificates wherever a sibling listener does.

**Declared state not enforced**
Look at infrastructure code for directives that ignore out-of-band changes to security attributes, disabled reconciliation or pruning, and resources referenced but not managed. Security attributes must stay under reconciliation, and each exception must name an owner and an expiry.

**Edge stage order and origin cache-directive override**
Order of edge stages (cache lookup, WAF, authentication, edge function) and edge rules that override origin cache directives, in every region and failover origin. A cached response must be served only after the access checks; origin `private` or `no-store` must survive edge rules; the origin must authenticate the edge.

**Remote-shell host and principal scope**
Remote-shell client calls, daemon configuration, authorized-key files, and certificate-principal maps: host keys must be checked against pinned known keys and never auto-accepted; each key or principal must map to named accounts with source, forced-command, subsystem, and forwarding limits that also hold through jump hosts.

**Registration, advertisement, and mapping origin**
Handlers that accept service registrations, route or address advertisements, lease options, and port-mapping requests: the sender must be authenticated and limited to names, prefixes, and ports it owns; conflicting or stale records need a defined winner and expiry; consumers must authenticate the endpoint they reach.

**Tunnel peer selectors and pushed routes**
Tunnel peer configuration and the gateway or client code that installs selectors, allowed address ranges, routes, and pushed resolver settings: each peer's ranges must be disjoint and bound to its authenticated key, pushed routes filtered by local policy, and rekey or failover must reinstall the same policy.

**Sandbox launcher fail-closed attachment**
Launcher code that starts untrusted code, on every launch, restart, restore, and compatibility path: namespace, cgroup, syscall-filter, and mandatory-access setup must each succeed and be verified before exec. Any setup error must abort the launch; no path may continue unconfined or attach policy after exec.

**Effective sandbox capability set**
The code that computes a run's effective capabilities from manifests, flags, overlays, compatibility modes, and fallback runners: the result must be deny-by-default, never broader than the declared grant, fixed to the run identity at launch, and reduced in the running worker when the grant is downgraded.

**Sandbox network egress**
The network setup of a sandboxed run and every host-side fetch or socket import: the run must have its own network namespace, a cleared proxy environment, and default-deny egress applied to each resolved address of both IP families, checked again after every redirect.

**Egress enforcement on every runtime**
Proxy settings, proxy-exception lists, and egress rules for each runtime that makes outbound requests: exception matching must use the canonical host and cover IPv6 and ports, proxy failure must not fall back to a direct connection, and queue, serverless, and regional workers must carry the same deny-by-default egress policy.

## Universal moves (apply across the above)

- Render every maintained environment and make a matrix of external port, workload identity, network peers, mounted secrets, and cloud resources. Differences require an owner or policy explanation.
- Follow a lower-trust request, object, label, or event into cloud policy. Show which workload credential performs the final operation and what condition should scope it.
- Diff normal deploy, migration, restore, node maintenance, failover, and local/emulator paths. Review behavior when mesh, admission, identity, secret, or policy service is unavailable.

## Validation rules (apply before reporting ANY finding here)

1. Establish the active source path and effective deployment object; otherwise use `needs_validation` and state which rendered manifest or owner-observed attachment is missing.
2. Name the lower-trust caller/workload, cloud or application identity, controllable selector, affected resource, and unauthorized operation or disclosure.
3. Verify provider and orchestrator defaults at the pinned version. Do not assume a public IP, reachable metadata service, permissive firewall, or absent admission attachment.
4. Local validation may render templates, evaluate policy, inspect container/user namespaces in an isolated fixture, or run an emulator with dummy identities. Do not probe live endpoints or alter shared cloud resources.
5. Return `confirmed` only with a complete active source trace and concrete boundary result. Return `needs_validation` with the exact deployed policy, identity attachment, overlay, network, or drift observation needed.
