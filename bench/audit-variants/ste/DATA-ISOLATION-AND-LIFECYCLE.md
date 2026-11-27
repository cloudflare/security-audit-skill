# Data Isolation and Lifecycle Hunting

#### When to use this file

If the target does one or more of these tasks, use this file:

- It stores multi-tenant data or access-controlled data.
- It derives search, index, cache, or analytics copies.
- It issues object links.
- It exports or restores records.
- It migrates schemas.
- It promises deletion, revocation, and retention behavior.

This domain follows one data item through each copy and each state transition. For endpoint-level access control, use `ATTACK-CLASSES.md`. For provider-level storage policy, use `CLOUD-AND-DEPLOYMENT.md`.

If the target is large, divide it into these areas:

- primary storage
- cache and search
- object and blob storage
- analytics and logs
- export and backup
- deletion and revocation
- migration

## Core discipline (include in every agent prompt for this domain)

```
- A tenant field or an owner field on a record is not isolation. For each code path that reads or writes the record, find the control that enforces this field. The control can be a query, a key, a path, a policy, or a row-level control.
- Follow each derived copy. Sanitized primary data can become unsafe in a location that has different ACL rules and retention rules. These locations are search, cache, analytics, export, previews, logs, replicas, and backups.
- Deletion and revocation are lifecycle contracts. Examine these copies in the boundary that the product promises: current, historical, cached, indexed, exported, restored, and queued copies.
- A privacy preference or a retention preference is not automatically a security vulnerability. Require an explicit data-access boundary or an explicit guarantee of deletion or revocation. Also require an unauthorized reader or later operation.
- Use `confirmed` for complete source-visible lineage and bounded dummy-tenant tests. If external storage policy, retention, CDN behavior, replica lag, or backup access is not available, use `needs_validation`.
```

## Tenant and object-isolation attack classes (subagent_type: `general`)

**Missing tenant or owner enforcement**
A query identifies an object but does not bind the object to the authenticated tenant or owner. As an alternative, the query trusts body fields to supply that identity. The query can be a read, update, delete, list, count, or bulk query. Compare these code paths: direct lookup, nested relationship, background, admin, import, and legacy.

**Composite-key and namespace collision**
One of these items omits the tenant or the environment: cache keys, object paths, database uniqueness, search document IDs, temporary files, or deduplication keys. Then two principals can overwrite or retrieve the same logical key. This occurs although the application records have separate owners.

**Policy and query disagreement**
The row-level policy, the ORM default scopes, the authorization filters, and the raw or bypass clients apply different predicates. Examine joins, aggregates, aliases, views, transactions, and `unscoped` clients or service clients. Also examine code paths for errors where the context is absent.

**Blob and signed-reference overreach**
A reference permits operations or namespaces that are beyond the access of the principal that issued the reference. As an alternative, the reference stays valid after the ACL of the object changes. The reference can be an object key, an attachment ID, a version ID, a shared link, or a signed URL. Bind the reference to the operation, the exact object or version, the audience, the expiry, and the tenant.

## Derived-data and disclosure attack classes (subagent_type: `general`)

**Search, cache, and index ACL drift**
The ACL or the lifecycle of a primary record changes, but the change does not invalidate a derived copy. The derived copy can be a searchable, cached, embedded, thumbnail, RSS, preview, or index copy. Examine the filter at retrieval time. Also examine document ingestion and invalidation.

**Analytics, logs, traces, and diagnostics as alternate readers**
The target emits private content or credentials into systems that have broader access, longer retention, or a mix of tenants. Confirm the data class and the realistic reader. These items are not sufficient: field names, public identifiers, and operator-only content that agrees with the intended policy.

**Enumeration and aggregate oracles**
One of these items discloses protected object state or protected account state: counts, filters, order, errors, unique constraints, response times, notification behavior, or existence checks. Require a concrete confidential predicate and an observable distinction. General response variance is not sufficient.

## Export, backup, restore, and migration attack classes (subagent_type: `general`)

**Export and backup scope expansion**
An artifact includes one of these items: other tenants, inaccessible object fields, soft-deleted data, secret values, or history above the access of the requester. The artifact can be an export, a snapshot, a portability package, a report, or a backup. Examine the per-item authorization after selection. Also examine the authorization to download the final artifact.

**Import and restore authority expansion**
A restore or an import has one of these defects:

- It bypasses the owner, schema, ACL, uniqueness, or validation rules.
- It overwrites resources that exist.
- It recreates records in a tenant that the requester cannot write to.

Validate the archive contents as untrusted data. Authorize the operation that results. Do not trust the earlier provenance.

**Migration default and ownership confusion**
One of these conditions occurs:

- Old records do not have tenant, ACL, or lifecycle fields.
- Incompatible IDs collide.
- A partial rollout causes new readers and old readers to apply different defaults.

Examine these code paths: backfill, dual-read/write, compatibility, rollback, and resumed-migration.

**Backup and replication boundary drift**
One of these items has a broader identity or tenant scope than primary data: encryption keys, storage accounts, cross-region replicas, restoration environments, or support snapshots. The source can confirm only the in-repo policy. Hosted access and retention require `needs_validation`.

## Deletion, revocation, and lifecycle attack classes (subagent_type: `general`)

**Soft-delete and tombstone bypass**
One of these items ignores the lifecycle predicate: direct lookup, search, relation traversal, object link, background processor, or restore. The item then returns a deleted or revoked record, or the item acts on that record. Examine whether a principal can re-register a soft-deleted identifier while references to it remain.

**Stale authorization and derived copy use**
One of these changes occurs: membership removal, ACL update, consent withdrawal, secret revocation, or role downgrade. The change does not invalidate sessions, caches, subscriptions, jobs, or materialized data. These items continue to authorize future operations.

**Retention and queued-work overrun**
Deletion completes in primary storage. At the same time, queued processors, retries, exports, analytics, or generated artifacts recreate or retain the data beyond the promised boundary. Find idempotent deletion and tombstone propagation.

**Restore reintroduces invalid state**
A backup, an undo, an undelete, or a replica recovery restores items that the current policy does not permit now. These items can be data, credentials, memberships, or permissions. Re-authorize the restored state. Reapply the lifecycle changes that occurred after the snapshot.

## Universal moves (apply across the above)

- Select one protected record. Draw these code paths for the record: primary write, query, cache, index, event, export, backup, deletion, and restore. Mark the principal and the tenant at each edge.
- Compare two dummy tenants through the same local service methods. Do the comparison again after each of these events: ACL change, deletion, account switch, and restore. Do not use real user data.
- Start at bypass clients, background jobs, migrations, global uniqueness, and cache keys. These code paths frequently omit the request-scoped identity that interactive endpoints have.

## Validation rules (apply before reporting ANY finding here)

1. Name these items:
   - the attacker or the lower-trust principal
   - the protected data or state
   - the affected owner or tenant
   - the alternate copy or operation
   - the unauthorized disclosure or mutation
2. Cite the intended source-of-truth policy. Also cite the code path that omits this policy or disagrees with it. Confirm that a different layer does not enforce the same tenant condition or lifecycle condition.
3. To prove cross-scope access or stale lifecycle behavior, use local dummy tenants and non-sensitive fixtures. Stop at the minimum observable record or operation.
4. If the proof requires external cache, object storage, replicas, analytics, backup, or retention policy, classify the finding as `needs_validation`. Also give the owner-observed check.
5. Return `confirmed` only with complete lineage and concrete boundary impact. Return `needs_validation` together with the exact fact that is unresolved. The fact can be a storage, ACL, invalidation, retention, or restore fact.
