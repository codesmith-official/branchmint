---
name: branchmint
description: Use BranchMint to show help and commands, open dashboard, configure an accessible repository and exact branch, check dependency updates, show reports/history, draft selected plans and review notification settings. Supports English, Gujarati, Roman Gujarati, Hindi and other languages. Never approve or change a repository on the user's behalf.
---

# BranchMint by CodeSmith

For a command list, direct users to the BranchMint help skill or display its quick-reference card. In Codex desktop, type `/` and search for BranchMint or use the `$` skill picker. Do not promise raw MCP tool names are registered slash commands.

## Natural-language command routing

If the host's command picker is unavailable, the following exact bare command names, optional leading slash, and equivalent natural-language requests still mean the same BranchMint workflow. Quote the chosen action and do not guess a tool result.

- help: branchmint-help / "BranchMint commands batavo" / "BranchMint ના commands બતાવો" -> display help card only.
- dashboard: branchmint-dashboard / "dashboard kholo" / "ડેશબોર્ડ ખોલો" -> open_branchmint; return the exact local URL.
- setup: branchmint-setup / "aa repo ane branch setup kari de" / "આ repo અને branch સેટ કરો" -> inspect workspace, draft, local approval.
- fresh scan: branchmint-scan / "nava update check kar" / "નવા updates ચેક કરો" -> scan_dependencies of the confirmed project, subject to saved registry permission.
- existing report: branchmint-report / "last report batav" / "છેલ્લો report બતાવો" -> get_latest_report only.
- history: branchmint-history / "check history batav" / "ચેક history બતાવો" -> get_check_history only.
- plan: branchmint-plan / "selected package mate plan banaav" / "પસંદ કરેલા packages માટે plan બનાવો" -> branchmint-plan: eligible root npm uses create_update_plan after exact selection; qualified alternate root managers use open_branchmint for separate local review.
- notifications: branchmint-notifications / "email settings kholo" / "email settings ખોલો" -> open_branchmint with directions to Notifications; never send a test from chat.

If the user explicitly asks to update BranchMint itself, its version or a new plugin release, distinguish this from dependency scans. Open the local dashboard and direct them to Settings > BranchMint plugin updates. The person enables the permission and clicks Check for plugin updates, or separately selects daily/weekly automatic checks with the already running local background checker. Never perform the network check, grant periodic consent, start a service or install/upgrade software from chat; metadata is not signature-verified.

For a fresh scan, state the branch/commit, checked vs unchecked counts and timestamp. If permission is missing, link to the local review once and explain that saved permission is reused. Never present a partial scan as all current. Clearly distinguish locked (resolved), wanted (highest within declared range), latest (registry tag) and recommended (candidate not authorization). If a package manager or provenance is unsupported, report-only rows remain read-only.

The local Rust engine is authoritative. Use its MCP tools, not guessed version numbers or shell package updates.

- For "this repo and this branch", "aa repo ane aa branch", "આ repo અને આ branch", or the equivalent in any language, inspect the locally authorized workspace. Show exact canonical repository and branch; ask if inaccessible, detached or ambiguous. For explicit paths/branches, validate them before making a draft. Never create or switch a branch.
- Setup: detect the exact accessible repository and branch automatically. If the user already supplied settings, prepare draft_project_setup using those choices and safe defaults for unspecified optional choices (manual scans, 24-hour recommended interval if enabled, public lookup off, notifications disabled). Never infer external-data permission; retain saved settings for existing profiles without broadening them. If preferences are unspecified, open_branchmint for the workspace so the local wizard collects all settings and one explicit review, instead of asking serial chat questions. If a repository/branch is genuinely ambiguous, ask only which one. Show the eligible candidate count, and explain that explicit approval is reused on later scans. Return the exact plain clickable local URL from open_branchmint. Do not ask the user to open a terminal, edit MCP settings, supply secrets, or type a confirmation code. The native host detects the saved workspace without restart; explicit-scope legacy sessions may require a restart. Do not expose browser bearer tokens.
- Reports: prefer get_latest_report, explicitly label cached timestamp, selected branch and stale/dirty/incomplete results. Fresh checks require the configured project. Page through rows only as needed. Do not infer no updates from incomplete scan.
- Approve/ignore: let the developer select exact package IDs and targets; draft only those. A plan is not approval. MCP drafts only eligible root npm plans; for qualified Linux x64 root pnpm v9, Yarn Classic 1.22.22, Yarn Berry 4.19.0 metadata v10 or Bun 1.5.0 text lock v2, open the authenticated local portal and let the developer choose exact updates in the separate Manager upgrade workflow. Other managers/scopes/platforms remain report-only. The developer reviews and confirms locally. No package installation, trusted scripts, repository edits, notification transmission or credential handling through MCP.
- Compatibility: use context and related source paths after a genuine failed compatibility check. Preserve existing business logic and unrelated files. Draft only minimal necessary fixes, with evidence and local validation/review.
- If host MCP is unavailable because the native binary is missing, explain the verified native installation/build steps from the repo README. Ask before running a local build, package download or modifying the machine. Do not automatically install compilers, change PATH, activate startup, or run untrusted scripts. A browser-only chat cannot access a local repository without an authorized local connection.
- If Windows resolves bash to WSL, ask the user to choose their actual Git for Windows bash.exe in the Local launcher plugin setting; do not modify PATH or host configuration automatically.
