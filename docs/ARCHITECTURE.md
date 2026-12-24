# Phase 01: Architecture

    CLI / scoped read-plan MCP → Shared core
        Git snapshot + registry + version math
            ↓
        Exact plan (branch, commit, lock hash, exact versions)
            ↓ human TTY approval
        Local runner, isolated copy
            ↓
        Lock resolution; unrelated direct versions unchanged
            ↓
        Baseline + updated validation
            ├─ pass / explicit not run → review → clean selected-branch worktree
            └─ fail → blocked, compatibility review required

The model cannot approve or write using MCP. Version checks are deterministic, not LLM calls. The baseline and upgraded snapshots are distinct; main can remain dirty while feature is scanned and prepared. Application does not switch branches, commit or push.

## Phases
1. Current working alpha: actual npm snapshot, plan, lock, tests, CLI and standard read/plan MCP.
2. Hardening: typed contracts, private registry controls, more dependency categories, transaction recovery, multi-OS and host tests.
3. Conditional minimal code compatibility repair: bounded model adapter, separately reviewable changes, test evidence; no unrelated refactor.
4. Implement Orbit v0.7 UI using authenticated local service.
5. Local team notifications: approved recipients, local vs pushed labels, idempotent delivery, digest. Remote scheduling rejected.
6. Expand ecosystems and client adapters by tested capability.

Official references: https://git-scm.com/docs/git-rev-parse ; https://git-scm.com/docs/git-worktree ; https://docs.npmjs.com/cli/v11/commands/npm-install/ ; https://docs.npmjs.com/cli/using-npm/config/ ; https://github.com/npm/node-semver ; https://modelcontextprotocol.io/specification/
