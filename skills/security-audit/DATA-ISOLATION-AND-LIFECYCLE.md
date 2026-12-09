# Data Isolation and Lifecycle Hunting
Signals: tenant, account_?id, org_?id, organization_?id, owner_?id, workspace_?id, zone_?id, site_?id, project_?id, team_?id, space_?id, realm_?id, (zone|account)_?tag, soft_?delete, deleted_?at, purge, retention, backup, restore, export_?(job|data|csv), gdpr
Path signals: tenant, account, owner, export, backup, restore, retention, delet

#### When to use this file

Reach for this file when the target stores multi-tenant or access-controlled data, derives search/index/cache/analytics copies, issues object links, exports or restores records, migrates schemas, or promises deletion, revocation, and retention behavior. This domain follows one data item through every copy and state transition. Use `ATTACK-CLASSES.md` for endpoint-level access control and `CLOUD-AND-DEPLOYMENT.md` for provider-level storage policy.

Split large targets by primary storage, cache/search, object/blob storage, analytics/logging, export/backup, deletion/revocation, and migration.

## Core discipline (include in every agent prompt for this domain)

```
- A tenant or owner field on a record is not isolation. Find the query, key, path, policy, or row-level control that enforces it for each read and write path.
- Trace derived copies. Sanitized primary data can become unsafe in search, cache, analytics, export, previews, logs, replicas, and backups with different ACL and retention rules.
- Deletion and revocation are lifecycle contracts. Check current, historical, cached, indexed, exported, restored, and queued copies within the product's stated boundary.
- Privacy or retention preference is not automatically a security vulnerability. Require an explicit data-access boundary or deletion/revocation guarantee and an unauthorized reader or later operation.
- Use `confirmed` for complete source-visible lineage and bounded dummy-tenant tests. Use `needs_validation` when external storage policy, retention, CDN behavior, replica lag, or backup access is unavailable.
```

## Tenant and object-isolation attack classes (subagent_type: `general`)
Signals: tenant, account_id, org_id, owner_id, workspace_id, namespace, zone_id, zone_tag, account_tag, site_id, project_id, team_id, space_id, realm

**Missing tenant or owner enforcement**
A read, update, delete, list, count, or bulk query identifies an object without binding it to the authenticated tenant/owner, or trusts body fields to supply that identity. Compare direct lookup, nested relationship, background, admin, import, and legacy paths.

**Composite-key and namespace collision**
Cache keys, object paths, database uniqueness, search document IDs, temporary files, or deduplication keys omit tenant or environment. Two principals can overwrite or retrieve the same logical key even though application records carry separate owners.

**Policy and query disagreement**
Row-level policy, ORM default scopes, authorization filters, and raw/bypass clients apply different predicates. Check joins, aggregates, aliases, views, transactions, `unscoped` or service clients, and error paths where context is missing.

**Blob and signed-reference overreach**
Object keys, attachment IDs, version IDs, shared links, or signed URLs permit operations or namespaces beyond the issuing principal's access, or remain valid after the underlying ACL changes. Bind operation, exact object/version, audience, expiry, and tenant.

## Derived-data and disclosure attack classes (subagent_type: `general`)
Signals: index, search, analytics, trace, metric

**Search, cache, and index ACL drift**
A primary record's ACL or lifecycle changes without invalidating a searchable, cached, embedded, thumbnail, RSS, preview, or index copy. Validate filtering at retrieval time as well as document ingestion and invalidation.

**Analytics, logs, traces, and diagnostics as alternate readers**
Private content or credentials are emitted into systems with broader access, longer retention, or tenant mixing. Confirm the data class and realistic reader; field names, public identifiers, and operator-only content under intended policy are not enough.

**Enumeration and aggregate oracles**
Counts, filters, ordering, errors, unique constraints, timings, notification behavior, or existence checks disclose protected object or account state. Require a concrete confidential predicate and observable distinction, not general response variance.

## Export, backup, restore, and migration attack classes (subagent_type: `general`)
Signals: export, backup, restore, migrat, import, snapshot, replica, region, residency

**Export and backup scope expansion**
An export, snapshot, portability package, report, or backup includes other tenants, inaccessible object fields, soft-deleted data, secret values, or history above the requester's access. Check per-item authorization after selection and authorization to download the final artifact.

**Import and restore authority expansion**
Restore/import bypasses owner, schema, ACL, uniqueness, or validation rules, overwrites existing resources, or recreates records in a tenant the requester cannot write. Validate archive contents as untrusted and authorize the resulting operation rather than trusting prior provenance.

**Migration default and ownership confusion**
Old records lack tenant/ACL/lifecycle fields, incompatible IDs collide, or partial rollout makes new and old readers apply different defaults. Review backfill, dual-read/write, compatibility, rollback, and resumed-migration paths.

**Backup and replication boundary drift**
Encryption keys, storage accounts, cross-region replicas, restoration environments, or support snapshots have broader identity or tenant scope than primary data. Source can confirm only in-repo policy; hosted access and retention require `needs_validation`. When a tenant restricts where data or keys may be stored or processed, does every derived copy (cache, log, analytics, backup, failover, support export) obey it? Does a fallback route send the data to another region when the allowed one is unavailable?

## Deletion, revocation, and lifecycle attack classes (subagent_type: `general`)
Signals: delete, soft_delete, revok, expire, retention, purge, tombstone

**Soft-delete and tombstone bypass**
Direct lookup, search, relation traversal, object link, background processor, or restore ignores the lifecycle predicate and returns or acts on a deleted/revoked record. Check whether soft-deleted identifiers can be re-registered before all references are gone.

**Stale authorization and derived copy use**
Membership removal, ACL update, consent withdrawal, secret revocation, or role downgrade does not invalidate sessions, caches, subscriptions, jobs, or materialized data that continue to authorize future operations. Where does each copy of a decision, grant, or entitlement live (cache, replica, pushed configuration, token claims, precomputed result)? Does the copy keep every condition of the original (address, time, scope, plan)? How long after a revoke or downgrade does each copy still allow? A failed or empty read of the copy must deny. Each writer of a replicated store must check that the value belongs to the owner of the key.

**Retention and queued-work overrun**
Deletion completes in primary storage while queued processors, retries, exports, analytics, or generated artifacts recreate or retain the data beyond the promised boundary. Find idempotent deletion and tombstone propagation.

**Restore reintroduces invalid state**
Backup, undo, undelete, or replica recovery restores data, credentials, memberships, or permissions that current policy no longer allows. Re-authorize restored state and reapply lifecycle changes made after the snapshot.

## More attack classes (subagent_type: `general`)

**Pagination cursor binding**
Signals: cursor, pagination, page_token, next_token, continuation
Pagination cursors and continuation tokens. A cursor returned by the client must be integrity-protected or validated again, and bound to the principal, tenant, and original filter and sort. Row policy and page-size limits must apply on every page, not only on the first query.

**Secondary object references**
Signals: parent_id, target_id, member_id, attachment_id, relation
Identifiers in a request that name a second object (parent, target, member, attachment, linked record): each must be loaded and authorized for the caller before it is stored or linked. A check on the primary object does not cover the object it references.

**Ambiguous composite-key construction**
Signals: cache_key, idempoten, dedup, lock_key, composite
Code that builds keys for caches, locks, deduplication, idempotency, and object paths: components must include resource type and be joined in an unambiguous encoding. Case folding, truncation, hashing, or a separator inside a component must not make the keys of two tenants equal.

**Generic identifier resolvers**
Signals: global_id, polymorph, slug, alias, node_id
Generic resolvers that load any type from one identifier (global node identifiers, polymorphic references, slug or alias lookups): the object policy of the resolved type must run on the resolved object, with the same checks as the dedicated route of that type.

**Operator cache partition and name reuse**
Signals: client_pool, cache_partition, recreat, name_reuse, tenant
Look at operator caches, client pools, and names that a tenant can reuse after delete and recreate. Cache and credential keys must include tenant, account, and region. A recreated namespace, project, or resource name must not inherit grants, bindings, or records of its predecessor.

**Metadata and filename disclosure**
Signals: exif, metadata, filename, original_name, originalname, gps
Upload, transform, preview, archive, and download code: original filenames, internal paths, document properties, image location tags, and tenant prefixes in object keys, URLs, or headers. Public representations must use opaque names, and transforms must strip all metadata that is not on an allowlist before storage or release.

**Policy-tag propagation to derived data**
Signals: classification, consent, purpose, region, retention
Schema fields and events that carry classification, purpose, consent, region, recipient, or retention tags: follow them through each transform, copy, and derived table. The tag must stay attached, and every export, analytics, support, model, or processor sink must check its current value before release or retention.

**Inference and re-identification from released data**
Signals: anonymi, aggregate, dataset, pseudonym, differential
Anonymised datasets, public releases, aggregate reports, and recommendation, embedding, or model-score endpoints: retained quasi-identifiers, small groups, raw confidence values, and unlimited repeated queries. Require a minimum cohort size, removed or generalised quasi-identifiers, coarse outputs, and a query budget for each caller.

**Namespace listing authorization**
Signals: autoindex, listing, list_objects, prefix, directory
Static file server, proxy, bucket, registry, and file-share configuration and list handlers: automatic directory indexes and prefix, version, tag, or catalog list operations. Listing must be denied by default, authorized separately from object read, and return only the names and metadata the caller may see.

**Crash dumps and support bundles**
Signals: crash, core_dump, coredump, minidump, support_bundle
Crash handlers, core-dump settings, and support-bundle collectors: which memory, files, configuration, and data stores they capture and where they store or upload the result. Require dump filters or disabled dumps for processes that hold secrets, redaction before collection, private file permissions, and bounded retention.

**File artifacts after failure or cancellation**
Signals: partial, cleanup, abort, staging, unlink
Error, cancellation, replacement, and restart paths of upload, extraction, conversion, and export: every staged part, partial tree, preview, and derived copy must be tracked and removed by idempotent cleanup. None may remain servable, and no later operation may reuse one under the same name.

**Snapshot and warm-worker reuse**
Signals: snapshot, checkpoint, warm, pool, resume
The points where snapshots, checkpoints, template images, and pooled workers are created and resumed: capture must precede secrets and tenant state; resume must reseed randomness, reissue credentials and handles, reapply current policy and quota, and start from fresh scratch.

## Universal moves (apply across the above)

- Pick one protected record and draw primary write, query, cache, index, event, export, backup, deletion, and restore paths. Mark principal and tenant at every edge.
- Compare two dummy tenants through the same local service methods, then repeat after ACL change, deletion, account switch, and restore. Do not use real user data.
- Start at bypass clients, background jobs, migrations, global uniqueness, and cache keys. These paths commonly omit request-scoped identity that interactive endpoints carry.

## Validation rules (apply before reporting ANY finding here)

1. Name attacker or lower-trust principal, protected data/state, affected owner/tenant, alternate copy or operation, and unauthorized disclosure or mutation.
2. Cite both intended source-of-truth policy and the path that omits or disagrees with it. Confirm another layer does not enforce the same tenant/lifecycle condition.
3. Use local dummy tenants and non-sensitive fixtures to prove cross-scope access or stale lifecycle behavior. Stop at the minimum observable record or operation.
4. If external cache, object storage, replicas, analytics, backup, or retention policy is required, classify `needs_validation` and state the owner-observed check.
5. Return `confirmed` only with complete lineage and concrete boundary impact. Return `needs_validation` with the exact unresolved storage, ACL, invalidation, retention, or restore fact.
