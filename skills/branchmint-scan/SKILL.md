---
name: branchmint-scan
description: Run a fresh dependency check on one configured branch. Use when explicitly invoked by the user.
---

# Fresh dependency scan

Use BranchMint MCP `list_projects` to identify the authorized project and exact configured branch, asking the user if ambiguous. If no project is available to this chat, open the local dashboard and explain how to choose it there; do not guess the workspace.

Call `scan_dependencies` only for that project and selected branch under the existing registry permissions. Report the branch, commit, scan time, totals, warnings and complete/incomplete status. Display rows as needed with the recorded current version, wanted/latest versions and update type. Missing or unchecked versions must remain unknown, not current; do not claim zero updates from incomplete results. Use `get_scan_page` for more rows. Never switch branches, install packages, trigger notifications or approve updates.
