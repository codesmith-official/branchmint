# Phase 02 — Engine hardening

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

The product remains a private alpha. Phase 02 is incremental; completion is contingent on the verification gates below.

## Checkpoint 02A: fail-closed engine and pre-push sanity

- Registry: an absent, unstable, or unlisted latest tag is incomplete, not current or actionable.
- Dependency structure: malformed declarations and oversize/malformed override trees cannot generate partial eligible plans.
- Exact plans: schema, selection count, row identity, duplicate selections, source range and current version are rechecked.
- Approval: finite, bounded timestamps; receipts retain HMAC and single-use protection.
- State: artifact ID/content checks; redirected state directories rejected; reviewed artifact directory checked before application.
- Rollback: readback verification and explicit failure if concurrent changes prevent restoration.
- Repository development gate: `npm run sanity` for source/format/credential screen and deterministic tests; `npm run sanity:push` adds live public-npm regression and clean-tree enforcement.
- `npm run hooks:install` installs the tracked pre-push gate in this repository's local Git configuration only. A new clone must opt in; existing custom hooks are not overwritten. CI runs the deterministic sanity gate.

## Checkpoint 02B: typed artifacts and compiler gate

- Pinned project-local TypeScript 5.9.3 and Node 24 type definitions; the portable JS compiler avoids native compiler bundles while the JavaScript to TypeScript migration is incremental. Zod uses the already-installed pinned version as an explicit core dependency.
- Runtime strict schemas for scan reports, selections, plans, approval receipts and run results reject unknown fields, type coercion, inconsistent summaries and incomplete passed/prepared results. Schema checks run at creation, persistence, loading and privileged preparation/application boundaries.
- Shared typed MCP pagination and a strictly checked state-store implementation; deterministic JSON hashing rejects non-JSON values. The public CLI and MCP entry points remain compatible.
- Compile-only assertions prove artifact discriminators and typed Store reads/writes; no generated runtime files or global tools required. `npm run typecheck` is mandatory in sanity and CI.
- Added runtime regressions for invalid rehashed reports/plans, malformed signed receipts/runs, pagination and canonical JSON values.

## Checkpoint 02C: interrupted apply recovery

- Write an authenticated, immutable local transaction journal plus exact original/updated bytes before the first target rename; file contents are flushed and read back. Each completed or rolled-back journal has a separate authenticated outcome record.
- New human-confirmed CLI `recover --run ... --worktree ...` restores only the two approved manifest/lockfile paths on the original repository, branch and base commit. It refuses incomplete/tampered backups, live writer processes, staged/unrelated changes and already-finalized transactions. Recovery never modifies the Git index, commits or pushes.
- Fault-injection tests stop a child process after the first rename and prove exact-byte recovery. A second fixture verifies unrelated edits and corrupted backups remain untouched. Ordinary live integration verifies completed applies cannot be recovered.
- Recovery is explicitly initiated, not an automatic rollback of successful upgrades. Local same-user filesystem access remains outside the independent security boundary. Windows lacks Node directory fsync here; process-stop scenarios are tested, not all power-loss or storage-failure modes. Keep journals/backups local until resolved.

## Checkpoint 02D: registry privacy and optional coverage

- Public origin checks use exact HTTPS npm origin, matching package tarball path, no credentials/query/fragment, and syntactically valid SHA-256 or stronger integrity metadata. All occurrences (including nested ones) are indexed; mixed/private/unverified names are withheld. A project `.npmrc` blocks public lookup and preparation without reading file contents.
- All lock entries must have public provenance for preparation, avoiding approval of a public row in an otherwise unsupported private tree. Current-version or latest-tag metadata gaps are incomplete, not actionable. Old public scans without provenance must be rescanned.
- Stable typed `registryEvidence` and `reasonCode` values appear in reports and the CLI; the policy module is included in strict TypeScript checking.
- Optional dependencies with unique direct declarations, a resolved public lock entry and exact approved version are now writable; duplicate direct categories, peer and override changes remain blocked/report-only. Baseline/post validation still runs when authorized, and unapproved direct resolutions must remain unchanged. Optional packages may be platform-specific; a lock entry is not proof of installation on every OS.
- Synthetic no-network fixtures verify privacy, custom config, lookalike URLs, weak integrity and duplicate declarations; the real npm fixture validates and applies one optional update.

## Checkpoint 02E: multi-project registry and notification configuration

- Strictly checked local signed project profiles support named repos, default/allowed branches, separate public npm and scope permissions, explicit register/replace/remove, and profile-bound scans/plans. Changed or removed profiles invalidate approval and apply; recovery can still restore the original signed transaction.
- Multi-project MCP mode explicitly allowlists project IDs and requires the original ID for saved reports/plans. Host and profile public lookup constraints intersect. Single-repository mode remains compatible; no MCP configuration-write or notification tools are exposed.
- Signed local global notification defaults and per-project snapshots implement the two-step setup model. Global copies remain unchanged when defaults are edited. Actual delivery and credentials are not implemented; configuration-only values cannot contain webhook URLs or passwords.
- Targeted fixtures prove two distinct repositories/branches, stale approval refusal, independent notification snapshots, no access to unlisted projects, and no notification recipients exposed to MCP.

## Remaining Phase 02 release gates

- Extend strict static checking from the contracts/state store to remaining core orchestration, CLI, MCP and runner.
- Extend structured diagnostics beyond scan rows; authenticated private registry support (currently withheld) and safe peer/override/monorepo upgrade strategies.
- Broader recovery fault injection (during recovery, storage failure/power loss); stronger credential and OS isolation.
- Broader peer/transitive analysis and adversarial tests, additional operating systems.
- Independent security review.

Do not advertise production readiness until these gates and the later product phases have been verified.
