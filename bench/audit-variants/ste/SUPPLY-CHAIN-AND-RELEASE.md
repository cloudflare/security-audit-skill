# Supply Chain and Release Hunting

#### When to use this file

If the target does one or more of these operations, then use this file:

- It resolves dependencies.
- It builds from untrusted contributions.
- It runs CI.
- It creates release artifacts.
- It signs builds or promotes builds.
- It loads plugins.
- It updates deployed software.

This domain includes the trust handoffs from the source and the dependency to the artifact that a user runs. For defects inside a local binary loader, use `MEMORY-SAFETY-AND-BINARY.md`. For runtime workload authority, use `CLOUD-AND-DEPLOYMENT.md`.

If a target is large, then divide the target into these parts:

- dependency resolution
- CI isolation
- artifact provenance
- release authorization
- updater/plugin trust

## Core discipline (include in every agent prompt for this domain)

```
- A mutable dependency or a known-vulnerable dependency is not a finding by itself. Show who can influence the resolution. Show which build consumes the dependency. Show which execution boundary or release boundary follows.
- Follow the integrity across each of these handoffs:
  - source identity
  - resolved inputs
  - build worker
  - artifact identity
  - test result
  - signature/attestation
  - promotion
  - update consumer
- CI configuration is authorization code. Answer these questions about each workflow:
  - Which event triggered the workflow?
  - Whose code runs?
  - Which secrets and which tokens exist?
  - What can the workflow publish or mutate?
- If a checksum comes from the same untrusted location as the artifact, then the checksum does not give independent integrity. Identify the trusted root. Identify the failure behavior.
- If you have bounded local validation for an in-repo control-flow failure, then use `confirmed`.
- If a fact about one of these items is not observable, then use `needs_validation`:
  - branch protection
  - hosted runner
  - registry
  - signing service
  - production promotion
```

## Dependency and build-input attack classes (subagent_type: `general`)

**Dependency source and namespace confusion**
The resolver configuration can select an unintended item of one of these types:

- public/private namespace
- fallback registry
- mirror
- repository
- source URL

Review these items:

- package names
- source priority
- lockfile use and checksum use
- alternate build files
- platform-specific resolution
- first-install behavior compared with update behavior

**Mutable and unbound build inputs**
A build consumes an input whose content can change without source review. The input is one of these types:

- branch
- tag
- unverified submodule
- downloaded tool
- generated asset
- remote include
- floating CI action
- container tag

Require a lower-trust writer and a path into the trusted build output. Reproducibility by itself does not prove authenticity.

**Generated-source and codegen provenance gaps**
One of these items produces executable content or shipped content:

- schema
- vendored archive
- generated client
- localization
- documentation example
- binary blob

This content does not get the same review and the same integrity gate as the source. Compare the local regeneration with the committed output. Verify who controls the input and who controls the generator.

**Build-context inclusion**
One of these items goes into a package or an image:

- secrets
- local configuration
- repository metadata
- test fixtures
- developer artifacts

The cause is that the build context and the ignore rules include more than the intended release inputs. Verify that the artifact from the build exposes a real credential, private data, or a privileged configuration.

## CI and automation attack classes (subagent_type: `general`)

**Untrusted code in a privileged workflow**
One of these events runs contributor-controlled code:

- pull request
- issue comment
- fork
- dependency update
- external event

The code runs with one of these privileged items:

- protected secrets
- write tokens
- deployment authority
- trusted runner

Compare these items:

- trigger type
- checkout ref
- approval gate
- environment protection
- narrowed permissions

Do not assume repository-host defaults that are not in the source.

**Workflow command and expression confusion**
An attacker controls one of these values:

- branch name
- commit message
- issue field
- artifact name
- matrix value
- generated output

The value goes into one of these locations without canonical validation:

- shell commands
- template expressions
- paths
- privileged workflow inputs

**Cache, artifact, and workspace trust mixing**
A lower-trust job can put data in one of these items:

- cache
- artifact
- shared workspace
- output

Later, a higher-trust job restores the item. The higher-trust job then executes the item or releases the item.

Review these items:

- cache keys and cache namespaces
- artifact producer identity
- digest binding
- retention
- whether the promotion re-resolves by a mutable name

**Automation identity overreach**
A CI job receives permissions that are more than is necessary for one of these items:

- operation
- repository
- environment
- duration

In addition, untrusted job inputs can select the affected resource. The absence of least privilege alone is hardening. Require a reachable privileged action.

## Release and update attack classes (subagent_type: `general`)

**Build-to-promotion substitution**
These steps do not refer to the same immutable digest:

- tests
- review
- signature
- publication

Instead, the steps refer to mutable items of these types:

- tags
- filenames
- channels
- artifact IDs

Review each of these steps between the build and the release:

- copy
- repack
- architecture merge
- provenance step

**Release authorization and signing-policy gaps**
The system accepts a release or a signature from one of these incorrect items:

- workflow
- repository
- branch
- environment
- key role
- threshold

Review the identity claims inside the attestations. Verify that the consumer validates these claims, and not only that a signature is valid. If the policy requires it, then rotation, expiry, and revocation must fail closed.

**Update metadata and rollback confusion**
An updater authenticates the payload bytes, but it does not authenticate one or more of these items:

- version
- product
- platform
- channel
- target path
- expiry
- rollback state

As an alternative, the updater accepts the metadata and the payload from different authorized transactions. Verify the atomic installation and the recovery behavior. A signature API call without policy binding is incomplete.

**Plugin and extension trust expansion**
One of these conditions occurs:

- An extension package gets host authority beyond its declared scope.
- A lower-trust publisher can replace the identity of a different publisher.
- The install/update hooks run before the authenticity checks and the capability checks.

The intended installation of arbitrary same-user plugins is not a privilege boundary.

## Universal moves (apply across the above)

- Start from a released digest or an installed update. Trace backward to each of these items:
  - source
  - generated input
  - credential
  - worker
  - cache
  - test result
  - authorization decision
- Compare the untrusted workflow events directly with the protected workflow events. Mark each persisted channel that crosses between them. For each of these channels, require an immutable identity and producer trust.
- Review the paths for these conditions:
  - revoked key
  - failed download
  - absent attestation
  - partial platform release
  - rollback
  - registry outage

  The failure policy is a part of release integrity.

## Validation rules (apply before reporting ANY finding here)

1. Name each of these items:
   - the lower-trust actor
   - the controllable source/cache/artifact/metadata
   - the trusted job or the updater that consumes this item
   - the result, which is unauthorized publication, code inclusion, secret disclosure, or privileged execution
2. Prove the artifact identity across the broken handoff. A different mutable name or an unbound digest must reach a real consumer.
3. Verify these built-in defaults for the pinned version:
   - package-manager defaults
   - repository-host defaults
   - registry defaults
   - signing defaults

   If a hosted control is unknown, then use `needs_validation`.
4. Keep the local validation bounded. Use these items:
   - a harmless fixture repository
   - a dummy credential marker
   - a local registry/config
   - a non-production artifact namespace

   Do not publish a real release. Do not change a real release.
5. If the handoff is complete and source-visible, and the result is meaningful, then return `confirmed`. Do not return `confirmed` in other conditions. Return `needs_validation` with the precise fact that an owner must observe. This fact is about one of these items:
   - branch
   - runner
   - registry
   - signing
   - deployment
