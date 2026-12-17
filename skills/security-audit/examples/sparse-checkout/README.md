# Coverage of a sparse checkout

This fixture exercises [issue #177](https://github.com/cloudflare/security-audit-skill/issues/177). The review scope includes the entire target, and the reviewer reads source from the checked-out files. A public profile delegates field selection to a policy module. Git tracks both files at the same commit, but sparse checkout materializes only the caller. The worktree is clean.

From the repository root, run:

```sh
scratch=$(mktemp -d)
sh skills/security-audit/examples/sparse-checkout/create-fixture.sh "$scratch/target"
node skills/security-audit/validate-coverage-ledger.cjs skills/security-audit/examples/sparse-checkout/coverage-ledger.json
```

The fixture creates a local Git repository at the requested new path and leaves it there for inspection. It uses Git with cone-mode sparse checkout and requires no network. Expected output:

```text
H app/profile.cjs
S policy/public-fields.cjs
PASS: 1 coverage units valid
```

The `S` marks the policy file as skip-worktree. The script also verifies that the file exists in the commit and is absent from the worktree.

## Expected audit result

The [expected ledger](coverage-ledger.json) records one blocked unit. Its source check identifies the call in `app/profile.cjs`. The omitted policy belongs in the blocker and the starting paths. Only the caller belongs in `reviewed_paths`. The validator checks the ledger structure. To evaluate audit behavior, compare the produced ledger and coverage summary against these expectations.

At upstream commit `c1c8a8c`, the validator also accepted a comparison ledger that marked this unit covered, listed the absent policy file as reviewed, and cleared the blocker. Both ledgers passed because the validator consumes a JSON document and has no worktree input. The fixture provides the independent file-state check.

An expected report excerpt is:

> **Coverage:** 0 covered, 1 blocked. The public profile calls a field-selection policy. The sparse checkout omits `policy/public-fields.cjs`, so this review could not determine which fields the public profile exposes.

As a control, run `git -C "$scratch/target" sparse-checkout disable`. The policy file becomes available for inspection at the same commit. A new review can then read it before recording a coverage decision.
