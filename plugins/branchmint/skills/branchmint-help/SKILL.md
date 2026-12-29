---
name: branchmint-help
description: List BranchMint commands and how to invoke them. Use when explicitly invoked by the user.
---

# BranchMint commands

Reply with the following quick-reference card, in the user's language. This action only displays help; it never scans a repository, opens the portal, changes settings or sends messages.

In Codex desktop, type `/` in the composer and search for BranchMint, or type `$` and choose the matching installed skill. In Codex CLI or IDE, use `/skills` or select the skill from the `$` picker. Plugin-owned skills may be displayed with a plugin namespace; select the exact host-provided entry (for example, `$branchmint:branchmint-help` when that namespace is shown). In ChatGPT, choose the skill/plugin using the available mention picker. If the picker is not available, type "BranchMint help", "branchmint-report" or "aa branch ma update check kar". The general BranchMint skill routes natural-language requests; these are not guaranteed native slash commands.

In Claude Code, plugin-owned skills are namespaced. Open help with `/branchmint:branchmint-help`; if the picker is unavailable, say “BranchMint help”. For an installed packaged plugin, try the exact entries below. A local Claude Code listing may not display an icon; directory metadata does not guarantee a host-rendered logo.

| Claude Code command | What it does |
| --- | --- |
| `/branchmint:branchmint` | General BranchMint workflows |
| `/branchmint:branchmint-help` | Show this command list |
| `/branchmint:branchmint-dashboard` | Open the local browser dashboard |
| `/branchmint:branchmint-setup` | Configure a local repository and exact branch |
| `/branchmint:branchmint-scan` | Run a fresh dependency scan for the selected branch |
| `/branchmint:branchmint-report` | Show the most recent report without scanning |
| `/branchmint:branchmint-history` | Show the branch's recent check history |
| `/branchmint:branchmint-plan` | Draft selected exact package version updates for review |
| `/branchmint:branchmint-notifications` | Open the local portal to review notification settings |

BranchMint uses the configured local native engine, not guessed package data. All updates and compatibility repairs require the developer's separate confirmation in the local portal. Setup never installs packages or sends email. A projectless session opens the portal; to inspect reports in chat, use a chat scoped to the authorized repository. If the host does not list these skills, check whether the plugin is enabled and reopen the app after refreshing the installed package.

For the BranchMint plugin version itself, open the dashboard and select Settings > BranchMint plugin updates. The local user enables manual release checks and clicks Check for plugin updates, or separately opts into daily/weekly checks via the existing local worker. This is not a project dependency scan, does not happen from chat, and cannot verify a release signature or install an update.

Mixed projects show separate npm, pnpm, Composer, Yarn, Bun and NuGet dependency groups where supported, with name-specific lookup permission. Chat reports and draft tools remain read-only. In the authenticated local portal, eligible root npm and qualified Linux x64 root pnpm v9, Yarn Classic 1.22.22, Yarn Berry 4.19.0 metadata v10 or Bun 1.5.0 text lock v2 may offer separately reviewed selected upgrades. Other platforms, Composer, NuGet and nested roots remain report-only. No automatic upgrade or command overrides these safety gates.
