# Protocols, RPC, and Messaging Hunting

#### When to use this file

If the target uses one or more of these items, use this file:

- gRPC
- GraphQL transports
- Cap'n Proto
- Thrift
- Protobuf
- custom binary protocols
- streaming RPC
- webhooks
- brokers
- queues
- pub/sub
- event buses

This file covers peer identity, logical message interpretation, routing, replay, ordering, and delivery semantics.

For parser memory safety, use `MEMORY-SAFETY-AND-BINARY.md`. For HTTP framing, use `WEB-PROTOCOL-AND-AUTH.md`. For availability impact, use `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`.

Use these items to divide a large system into parts:

- producer/consumer pair
- external/internal peer role
- synchronous RPC
- stream
- asynchronous message path

## Core discipline (include in every agent prompt for this domain)

```
- "Internal" is not authentication. Identify the peer identity at each hop. Show how the peer identity becomes the application principal that the code uses for authorization.
- Schema validation proves only the message shape. Schema validation does not prove provenance, resource authority, ordering, or safe values. Follow the decoded fields to the policy and to the side effects.
- Broker guarantees and application guarantees are different. Before you evaluate state changes, record the behavior of each of these items:
  - retry
  - ordering
  - acknowledgment
  - deduplication
  - transaction
- Parser disagreement must have two concrete consumers, two concrete schema versions, or two concrete wire representations. Parser disagreement must also have one security-relevant divergent value.
- If a path is source-complete and has bounded local producer/consumer tests, use `confirmed`. If the broker ACL, the service-mesh identity, the topic attachment, or the compatibility behavior is outside the repository, use `needs_validation`.
```

## Framing, schema, and interpretation attack classes (subagent_type: `general`)

**Message boundary and canonicalization disagreement**
Components disagree on one or more of these items:

- length
- compression
- duplicate fields
- unknown fields
- encoding
- numeric width
- normalization
- envelope/body precedence

Compare generated parsers, custom parsers, gateways, language bindings, and version converters. Confirm which principal, resource, or operation is different after the components decode the message.

**Union, enum, and default confusion**
One of these items reaches code that assumes a validated case:

- unknown variants
- missing discriminators
- zero values
- default privileges
- compatibility mappings

Review the exhaustive dispatch and the default branches. Review how old consumers interpret new fields.

**Envelope and payload identity mismatch**
Authorization uses routing metadata or envelope metadata that seems to be trusted. At the same time, the handler operates on one of these items in the body:

- tenant
- account
- subject
- object
- sender

This item conflicts with the metadata. Identify the authoritative source. Make sure that clients cannot override the authoritative source.

## RPC identity and authorization attack classes (subagent_type: `general`)

**Interceptor and method-path inconsistency**
An authn/authz interceptor applies to unary methods. But the interceptor does not apply to one or more of these items:

- streams
- reflection
- health
- gateway-transcoded paths
- compatibility services
- individual stream messages

Compare all registrations and all routes that go to the same operation.

**Peer identity to application-principal confusion**
One of these items authenticates a channel:

- mTLS
- workload identity
- bearer metadata
- forwarded identity
- broker credentials

But a caller-controlled field selects the user or the tenant. A deterministic policy must bind the channel identity to the claimed principal.

**Per-item and streaming authorization gaps**
The code authorizes a stream, subscription, batch, or bulk message only one time. Later items then refer to different resources. Alternatively, later items continue after the revocation of a role, a membership, or a token. If the scope can change at a point, do the authorization check again at that point. Bind each subscription to its original principal.

**Callback and reply-correlation confusion**
Correlation IDs are predictable, reused, or cross-tenant. As a result, a response, webhook, cancellation, or acknowledgment can satisfy the open operation of a different caller. Bind each open request to the authenticated peer, the tenant, the operation, and the lifecycle.

## Broker and queue isolation attack classes (subagent_type: `general`)

**Topic, routing-key, and subscription scope gaps**
A publisher or a subscriber can select one of these items of a different tenant:

- topic
- wildcard
- consumer group
- partition
- reply queue
- dead-letter route

If the broker-enforced ACLs are visible, review them. Review the application-side namespace construction. Tenant text in a payload is not isolation.

**Dead-letter, retry, and diagnostic disclosure**
The system routes messages to dead-letter queues, error topics, tracing, or operator views. These messages contain secrets or cross-tenant payloads. A lower-trust consumer can access these secrets or payloads. Review the policy and the redaction at the failure path. Do not review only the normal delivery.

**Untrusted producer treated as control plane**
A message body can declare that it is an admin event, provider callback, replication record, or migration instruction. The producer and the event type do not have independent authentication. Before the code handles the message with privilege, verify the signatures and the source/account/audience binding.

## Replay, ordering, and transaction attack classes (subagent_type: `general`)

**Duplicate delivery and idempotency gaps**
Retries or redelivery repeat a side effect. The cause is that deduplication is missing, occurs after the mutation, or uses a key that collides across tenants or operations. Confirm the delivery model of the broker. Confirm the side effect that is not naturally idempotent.

**Out-of-order and stale message acceptance**
An older state, a revoked membership, canceled work, or a pre-step-up authorization arrives after a newer state. The older item then overwrites the newer state. Review sequence/version checks, tombstones, partition changes, and restore/replay workflows.

**Acknowledgment/commit ordering defects**
Acknowledgment occurs before the durable commit. As a result, the system loses security-relevant work. Alternatively, the commit occurs before an unreliable acknowledgment. As a result, the system duplicates a mutation. Evaluate the transactional outbox/inbox behavior and the failure recovery.

**Partial multi-consumer transitions**
Several consumers together implement one authorization transition or one business transition. But retries and partial failure leave only a subset committed. Identify the invariants that must become durable atomically or must compensate with current authorization.

## Universal moves (apply across the above)

- For each message family, draw producer → broker/transport → gateway → consumer → storage. At each hop, record the authenticated peer, the authoritative tenant/resource fields, the validation, and the side effect.
- Supply the same small fixture to each in-repo schema version or language binding. Test duplicate, missing, unknown, boundary, replayed, and reordered messages. Do not cause load when you do these tests.
- Compare the normal, retry, dead-letter, replay, migration, reflection, stream, and gateway-transcoded routes. The security policy must continue to apply when the transport changes.

## Validation rules (apply before reporting ANY finding here)

1. Identify each of these items:
   - the realistic producer or peer
   - the accepted message
   - the authenticated channel identity
   - the affected principal/resource
   - the unauthorized mutation or disclosure
2. For a disagreement claim, cite the two parsers/consumers and the divergent decoded value. If one of the two sides rejects the message safely, do not confirm the claim.
3. For a replay/order claim, establish the actual delivery guarantees. Reproduce the invariant failure with a bounded local/in-memory transport.
4. For authorization and isolation, verify all layers that are visible in the source: interceptor, broker ACL, gateway, and consumer. If external attachments exist, the candidate is `needs_validation`.
5. If you have the complete message lifecycle and an observed meaningful result, return `confirmed`. If you do not have these two items, do not return `confirmed`. If you return `needs_validation`, include the exact broker, service identity, route, or delivery fact that is necessary.
