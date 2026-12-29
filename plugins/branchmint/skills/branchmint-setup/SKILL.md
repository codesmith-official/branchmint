---
name: branchmint-setup
description: Set up an authorized repository and exact branch. Use when explicitly invoked by the user.
---

# Set up a project

Follow the general BranchMint skill's setup and authorization rules. Resolve the exact locally authorized Git repository and branch using `inspect_workspace` and `list_local_branches` when needed. If the session is projectless or the workspace is unavailable, open the local dashboard with `open_branchmint` and let the developer pick the repository there.

For a scoped project, avoid serial chat questions: inspect the exact branch, then open the local wizard so it can collect settings and registry consent once. If the user supplied explicit settings, draft them with safe defaults for unspecified options: manual checks, recommended interval 24 hours if enabled, public lookup off and notifications disabled. Never infer network permission or overwrite existing settings. Local review is required; show the returned clickable link. When the workspace or branch is ambiguous, ask the one question needed to resolve it. Never create or switch branches, confirm setup, request secrets in chat, change files or send notifications.

Mixed repositories may contain root Node, nested Node, and Composer/PHP groups. Root npm permission does not authorize nested npm names; review a separate manual nested opt-in. Composer requires an exact individually reviewed public package name list from the local inspection; default off, never infer or use a vendor wildcard. A Composer-only or nested-only project may use manual report checks. Existing scheduled checks and outbound notifications remain root npm only.

Yarn, Bun and NuGet each have separate optional exact-name consent lists. Review detected candidate names in the local portal, never infer existing npm/Packagist permission or authorize a wildcard. NuGet IDs are normalized lowercase; public metadata does not establish actual private feed identity. Manual comparison only, no setup-time lookup.
