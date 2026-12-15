# Resource Exhaustion and Availability Hunting

#### When to use this file

If untrusted input can use a resource, then use this file. If untrusted input can cause a deadlock or a crash of a shared service, then also use this file.

The untrusted input can be one of these items:

- requests
- messages
- files
- tenant state
- agent work

The resource can be one of these items:

- CPU
- memory
- disk
- connections
- worker slots
- paid APIs
- queue capacity

This domain shows the difference between a general performance issue and an availability vulnerability that a reviewer can examine in the source code. Do not apply stress to a shared service or a live service to validate a finding.

Use `MEMORY-SAFETY-AND-BINARY.md` for memory-integrity defects. Use `PROTOCOLS-RPC-AND-MESSAGING.md` for broker delivery logic. A reachable fatal error belongs in this file because of its shared impact. This is true even if a different file is applicable to the parser that contains the error.

## Core discipline (include in every agent prompt for this domain)

```
- Each finding must have these three items:
  - an input-to-cost path
  - the absence of an effective limit
  - an impact on another user, a shared service, a safety function, or operator-owned spend
- Work that limits itself in the process of the requester is not a service vulnerability.
- An absent rate limit is not sufficient. Before you report that a path has no limit, examine these items:
  - body/message/file limits
  - concurrency
  - queues
  - deadlines
  - database constraints
  - upstream gateways
  - per-tenant quotas
- Do not do stress tests, saturation tests, or production tests. Use these methods:
  - asymptotic analysis
  - small boundary fixtures
  - mocked paid calls
  - strict local resource limits
  - deterministic cancellation tests
- Give the attacker cost, the service work, the persistence, the scope, and the recovery.
- One input of limited size can have a superlinear shared effect or a persistent shared effect. This case is very different from sustained volume.
- If a limit failure is visible in the source code and you showed the failure safely, then use `confirmed`.
- If one of these items is not in the repository, then use `needs_validation`:
  - upstream limits
  - deployed topology
  - autoscaling
  - paid quota
  - recovery behavior
```

## Computational amplification attack classes (subagent_type: `general`)

**Superlinear parsing, matching, or evaluation**
Small accepted input causes one of these behaviors:

- catastrophic regex backtracking
- nested parsing
- recursive validation
- symbolic evaluation
- graph traversal
- template expansion
- adversarial sort/hash behavior

Find the accepted depth/cardinality and the complexity. Then show a limited growth curve locally.

**Decompression and representation amplification**
The input is compressed, sparse, nested, aliased, or encoded. The input expands to much more than the transfer size or the file size that the code examined. Examine the limits after each expansion and across the parser stages. Include these items:

- archives
- images
- fonts
- structured documents
- protocol compression tables

**Database and downstream query amplification**
A small request causes one or more of these effects:

- broad scans
- pathological joins
- fan-out
- sort/aggregation that has no limit
- many downstream calls

The cause is that one or more of these items have no limit:

- query depth
- filter cardinality
- pagination
- expansion fields

Make sure that the authorization does not intentionally permit the same resource scope.

## Resource accumulation attack classes (subagent_type: `general`)

**Unbounded buffering and cardinality**
One or more of these items accumulate without per-item limits and aggregate limits:

- bodies
- out-of-order streams
- uploads
- sessions
- unique cache keys
- metrics labels
- log fields
- subscriptions
- pending jobs

Find the cleanup and the expiration for each of these events: disconnect, timeout, cancellation, and partial parse.

**File descriptor, handle, and temporary-resource leaks**
Malformed work or canceled work does not do the cleanup. The work keeps one or more of these resources:

- sockets
- files
- database cursors
- timers
- subprocesses
- temporary files
- object references

Make sure that the leak repeats in a limited number of local iterations. Make sure that the leak has an effect on a shared pool.

**Detached work after cancellation**
A client timeout, a disconnect, a canceled job, or a failed authorization returns control. But the database work, the model work, the network work, or the worker work continues. Trace the cancellation propagation and the deadline propagation through each layer.

## Quota and scheduling attack classes (subagent_type: `general`)

**Pre-authentication work imbalance**
One or more of these expensive operations occur before authentication and before the earliest size/rate gate:

- parsing
- key lookup
- cryptography
- decompression
- external requests

Compare the minimum requester work with the cost to the shared service. Examine the upstream limits.

**Quota-accounting scope and reset gaps**
The quota accounting uses a dimension that the attacker can influence. The dimension can be an IP, a route, a tenant, a key prefix, a task ID, or a different dimension. As a result, the work of one principal can bypass its intended budget or use the allocation of a different principal. Examine integer overflow, distributed races, retries, reconnects, and account switches.

**Worker, pool, and priority starvation**
Low-priority jobs or attacker-controlled jobs hold one or more of these resources:

- shared locks
- workers
- database pools
- event-loop turns
- scheduler priority

Unrelated users need these resources. A finding must have a path that bypasses queue/concurrency fairness or keeps a slot after its deadline.

## Failure and recovery attack classes (subagent_type: `general`)

**Reachable fatal error or deadlock**
An untrusted input reaches one of these results in a shared process:

- `panic`
- abort
- fatal assertion
- unhandled exception
- process exit
- lock cycle
- infinite loop

Find the supervisor scope. Find if one worker or the full service becomes unavailable. A restarted isolated worker can decrease the impact but does not remove the defect.

**Retry storm and fail-open amplification**
One of these events starts synchronized retries or retries that have no limit:

- timeouts
- dependency errors
- partially processed messages
- health-check failures

The retries have none of these controls: jitter, upper limits, circuit breakers, and deduplication. Make sure that one limited failure source can cause persistent aggregate work.

**Poison-record and head-of-line blocking**
One malformed record or one malformed message fails repeatedly at the front of a shared unit. The shared unit can be a queue, a partition, a startup scan, a migration, or a recovery loop. Examine the skip/quarantine policy and the offsets. Find if other tenants share the blocked unit.

**Unsafe recovery and capacity rollback**
A restart path, a restore path, a fallback path, or a cleanup path does one of these actions:

- It builds again a state that has no limit.
- It ignores the current quotas.
- It restores the input that immediately causes the failure again.

Recovery correctness is a part of availability.

## Universal moves (apply across the above)

- Make an input-to-resource table. Include these items in the table:
  - earliest accepted size/cardinality
  - work before auth
  - downstream fan-out
  - persistence
  - shared pool
  - the owner of the limit and the cleanup
  - recovery
- Compare the aggregate limits with the per-object limits. Ten thousand valid one-byte items can bypass a per-message limit. At the same time, these items can exhaust the tenant-wide state or the process-wide state.
- Validate only in an isolated fixture that has strict CPU/memory/time limits and small growth points. Mock the external calls and the paid calls. If you can see the absent limit or the absent cancellation, then stop.

## Validation rules (apply before reporting ANY finding here)

1. Identify these items:
   - the untrusted input
   - the requester work
   - the service amplification or the retained resource
   - the shared blast radius
   - the recovery

   If limits are absent and there is no concrete shared impact, then the finding is hardening.
2. Make sure that no limit that is visible in the source code prevents the path. The limit can be an upstream limit, a parser limit, a queue limit, a tenant limit, or a framework limit. If the deployed controls are unknown, then use `needs_validation`.
3. If the finding is superlinear behavior, then find the accepted complexity. Also show the limited local growth. If the finding is a leak, then show repeatable retention after the point where the cleanup must occur. If the finding is a fatal path, then identify the process/supervisor isolation.
4. Use these properties to set the priority of each finding:
   - low requester work
   - unauthenticated reachability
   - cross-tenant scope
   - persistence
   - poor recovery

   Do not validate in a way that has an availability impact.
5. If a finding does not have both safe local proof and a meaningful shared effect, then do not return `confirmed`. If you return `needs_validation`, then include the exact upstream limit, topology, quota, or recovery observation that an owner must examine.
