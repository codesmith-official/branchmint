---
name: branchmint-plan
description: Draft selected dependency changes for local human review. Use when explicitly invoked by the user.
---

# Draft selected package updates

Follow the general BranchMint skill's approval and compatibility rules. Obtain and verify the relevant report using `list_projects` and `get_latest_report`; the report must belong to the exact authorized branch. Ask the developer which package IDs and exact target versions to include. Do not infer approval or silently broaden the selection. If data is incomplete, dirty or stale, explain the blocker and allow a fresh check only when requested and possible.

Call `create_update_plan` with the explicitly selected exact targets and scan ID. Show the plan and its limitations; optionally call `inspect_update_impact` for affected source paths. Open the local dashboard with `open_branchmint` for human review and confirmation. The plan is never approval; do not install, apply, repair, validate with untrusted scripts, change repository files, or request credentials in chat. For failed compatibility checks, use the general BranchMint skill's narrowly scoped repair-candidate workflow and separate review.
