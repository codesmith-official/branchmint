---
name: branchmint-report
description: Read the latest saved dependency report without rescanning. Use when explicitly invoked by the user.
---

# Latest dependency report

Identify the authorized project/branch through `list_projects`. Ask if ambiguous. If none is accessible, offer the local dashboard through `open_branchmint`. Use `get_latest_report` for the selected project and branch and read further pages only as needed.

Show the actual timestamp, commit, branch, stale/dirty and incomplete status, summary counts and recorded current/wanted/latest versions and update types. Explain missing values or warnings, do not invent versions or imply an incomplete scan found no updates. If no cached report exists, tell the user; offer BranchMint scan rather than silently starting one. Do not mutate the repository or send messages.
