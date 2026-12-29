---
name: branchmint-scan
description: Run a fresh dependency check on one configured branch. Use when explicitly invoked by the user.
---

# Fresh dependency scan

Use BranchMint MCP `list_projects` to identify the authorized project and exact configured branch, asking the user if ambiguous. If no project is available to this chat, open the local dashboard and explain how to choose it there; do not guess the workspace.

Call `scan_dependencies` only for that project and selected branch under the existing registry permissions. Report the branch, commit, scan time, totals, warnings and complete/incomplete status. Display rows as needed with the recorded current version, wanted/latest versions and update type. Missing or unchecked versions must remain unknown, not current; do not claim zero updates from incomplete results. Use `get_scan_page` for more rows. Never switch branches, install packages, trigger notifications or approve updates.

For mixed projects, the result lists group IDs and an overallSummary in addition to the selected group's summary. Read further group pages using get_scan_page and report root-specific totals and checked/unknown status. Root npm, nested Node, and Composer retain separate consent and eligibility. No package name is sent to Packagist without the exact saved local approval. Composer and nested Node reports cannot be upgraded by BranchMint; existing scheduled checks/notifications are root npm only.

Yarn, Bun and NuGet comparison use separate saved exact-name local permissions, disabled by default. Group IDs and overallSummary expose them alongside existing npm/pnpm/Composer. Show actual supported lock formats and unchecked scopes, never infer updates where unavailable. No scheduled or external notification delivery for these additional managers. Chat scans are read-only; check the authenticated local portal for eligible qualified Linux x64 root pnpm v9, Yarn Classic 1.22.22, Yarn Berry 4.19.0 metadata v10 or Bun 1.5.0 text lock v2 selected upgrades. Other platforms, Composer, NuGet and nested roots remain report-only.
