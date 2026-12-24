---
name: branchmint-history
description: Show recent check history for one configured branch. Use when explicitly invoked by the user.
---

# Recent check history

Resolve the authorized project and exact branch with `list_projects`, asking if ambiguous. If none is accessible, open the local dashboard using `open_branchmint` for the user to select a project. Call `get_check_history` for the selected project and branch. Summarize timestamp, source, status, counts, and warnings where available. Paginate only when needed. Never start a new scan, change a repository or send notifications just to show history.
