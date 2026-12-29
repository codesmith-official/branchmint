---
name: branchmint-report
description: Read the latest saved dependency report without rescanning. Use when explicitly invoked by the user.
---

# Latest dependency report

Identify the authorized project/branch through `list_projects`. Ask if ambiguous. If none is accessible, offer the local dashboard through `open_branchmint`. Use `get_latest_report` for the selected project and branch and read further pages only as needed.

Show the actual timestamp, commit, branch, stale/dirty and incomplete status, summary counts and recorded current/wanted/latest versions and update types. Explain missing values or warnings, do not invent versions or imply an incomplete scan found no updates. If no cached report exists, tell the user; offer BranchMint scan rather than silently starting one. Do not mutate the repository or send messages.

When the report contains groups, display every detected ecosystem/root and the overallSummary, separate summary and groupComplete for each. Use get_scan_page with the returned group ID to read a sidecar page; never interpret an overall incomplete report as no updates. Composer and nested Node are report-only, with no approval or ignore actions. A candidate is not a compatibility-verified upgrade.

Yarn/Bun root and nested tables and NuGet project/target-framework rows are read-only in chat. Eligible Linux x64 root pnpm v9, Yarn Classic 1.22.22, Yarn Berry 4.19.0 metadata v10 or Bun 1.5.0 text lock v2 may offer a separate selected-upgrade workflow in the authenticated local portal. Other platforms, nested groups, Composer and NuGet remain report-only. NuGet listed candidates are not recommendations or compatibility proof. Show separate totals and unknown states; never route alternate-manager rows to MCP approval/ignore/apply.
