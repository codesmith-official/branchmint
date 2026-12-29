---
name: branchmint-plan
description: Draft selected dependency changes for local human review. Use when explicitly invoked by the user.
---

# Draft selected package updates

Follow the general BranchMint skill's approval and compatibility rules. Obtain and verify the relevant report using `list_projects` and `get_latest_report`; the report must belong to the exact authorized branch. Ask the developer which package IDs and exact target versions to include. Do not infer approval or silently broaden the selection. If data is incomplete, dirty or stale, explain the blocker and allow a fresh check only when requested and possible.

For eligible root npm, call `create_update_plan` with the explicitly selected exact targets and scan ID. For eligible Linux x64 root pnpm v9, Yarn Classic 1.22.22, Yarn Berry 4.19.0 metadata v10 or Bun 1.5.0 text lock v2, do not call the npm draft tool: use `open_branchmint` and let the developer choose and review exact versions in the separate local Manager upgrade workflow. Other scopes and platforms remain report-only. For the npm draft, show the returned plan and its limitations; optionally call `inspect_update_impact` for affected source paths. Open the local dashboard with `open_branchmint` for human review and confirmation. The plan is never approval; do not install, apply, repair, validate with untrusted scripts, change repository files, or request credentials in chat. For failed compatibility checks, use the general BranchMint skill's narrowly scoped repair-candidate workflow and separate review.
