# Phase 03 - Controlled compatibility repair (alpha)

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

## What each approved version update does

BranchMint scans committed source for occurrences of **every selected package** and records a bounded per-package path report (including no direct match/unknown). It resolves only approved exact direct versions, validates the original baseline and updated snapshot when authorized, and reports dependency conflicts. These checks do not use an LLM. The coding host reviews the version-specific official migration guidance and related usages; static string matching is not proof of API compatibility, and tests are only as strong as the project's coverage.

If an update passes its checks, the existing manifest/lock-only application path stays unchanged. It does not silently rewrite code. If the host identifies a breaking change that is not reproduced by the available checks, stop and request targeted human review or a separately authorized test; this alpha does not apply source changes based on an unsupported assertion.

## Model-assisted repair when necessary

Only a run with a passing baseline, successful updated dependency installation, and failed updated project check is eligible. A failed installation, baseline failure, offline artifact or unapproved package is not a source-repair opportunity.

1. The LLM host examines the specific approved package versions, official migration documentation and the reported source usages, using user-authorized project access. No automatic model/network call is made by BranchMint; ordinary version checking costs no model tokens. Local `impact --plan` and `repair-context` or the corresponding MCP tools provide paths, exact source hashes, package targets and failed check names, not raw source or errors.
2. The model proposes a JSON array of one to five **existing** related source file replacements. Each entry contains `path`, `package`, `beforeHash`, `replacement` (complete proposed source text) and `reason` (why compatible with the approved version). Candidate validation checks the exact committed file hash, direct dependency reference, text and changed-line budget (80 per file, 120 total), and rejects tests, configuration, generated files, unrelated packages, new/deleted/renamed paths, path traversal and certain newly introduced risky operations. These are conservative bounds, not proof of equivalent business logic.
3. Present the exact changed span and migration reason to the owner. `repair-validate` requires explicit trusted-project-script approval. It recreates an isolated committed snapshot with the exact approved dependency artifacts and candidate source bytes. Run npm ci and standard tests/lint/typecheck/build; verify no tracked file was altered by the checks. Failed validation blocks application.
4. `repair-apply` displays the diff and requires separate exact approval. A validated candidate can update only package.json, package-lock.json and the exact reviewed source files in the clean selected branch/worktree. Transaction journal stores exact before/after bytes and hashes before any edit. Interrupted application can restore exact originals with explicit recovery; staged/unrelated edits, corrupt snapshots and changed branches block recovery. No automatic commit, push, branch change or deployment.

```bash
node src/cli.mjs impact --plan <plan-id>
node src/cli.mjs repair-context --run <failed-run-id>
node src/cli.mjs repair-propose --run <failed-run-id> --patch <local-candidate-json>
node src/cli.mjs repair-preview --candidate <candidate-id>
node src/cli.mjs repair-validate --candidate <candidate-id>
node src/cli.mjs repair-apply --repair <validated-repair-id> --worktree <path>
node src/cli.mjs repair-recover --repair <validated-repair-id> --worktree <path>
```

MCP tools `inspect_update_impact`, `get_compatibility_context`, and `create_repair_candidate` are limited to the explicitly configured project, branch and registry policy. They cannot authorize a source edit, run project scripts, apply or push. An applied repair can queue a sanitized local update event for an explicitly configured project; no real send is required by the repair.

## Verification and release gates

The compatibility path is exercised against synthetic source/version incompatibility with real public npm dependency installation, unchanged tests and exact validated local apply; it does not demonstrate every possible API migration. No real customer project or actual LLM completion has been used. Host-specific prompt/package integration, richer semantic impact and migration-guide support, peer/monorepo support, independent security review and wider fault/OS testing are required before production release. Human review of business logic is mandatory. Never weaken tests to make a repair pass.
