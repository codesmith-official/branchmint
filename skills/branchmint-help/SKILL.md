---
name: branchmint-help
description: List BranchMint commands and how to invoke them. Use when explicitly invoked by the user.
---

# BranchMint commands

Reply with the following quick-reference card, in the user's language. This action only displays help; it never scans a repository, opens the portal, changes settings or sends messages.

In Codex desktop, type `/` in the composer and search for BranchMint, or type `$` and choose the matching installed skill. In Codex CLI or IDE, use `/skills` or select the skill from the `$` picker. Plugin-owned skills may be displayed with a plugin namespace; select the exact host-provided entry (for example, `$branchmint:branchmint-help` when that namespace is shown). In ChatGPT, choose the skill/plugin using the available mention picker. If the picker is not available, type "BranchMint help", "branchmint-report" or "aa branch ma update check kar". The general BranchMint skill routes natural-language requests; these are not guaranteed native slash commands.

| Skill | What it does |
| --- | --- |
| branchmint | General BranchMint workflows |
| branchmint-help | Show this command list |
| branchmint-dashboard | Open the local browser dashboard |
| branchmint-setup | Configure a local repository and exact branch |
| branchmint-scan | Run a fresh dependency scan for the selected branch |
| branchmint-report | Show the most recent report without scanning |
| branchmint-history | Show the branch's recent check history |
| branchmint-plan | Draft selected exact package version updates for review |
| branchmint-notifications | Open the local portal to review notification settings |

BranchMint uses the configured local native engine, not guessed package data. All updates and compatibility repairs require the developer's separate confirmation in the local portal. Setup never installs packages or sends email. A projectless session opens the portal; to inspect reports in chat, use a chat scoped to the authorized repository. If the host does not list these skills, check whether the plugin is enabled and reopen the app after refreshing the installed package.
