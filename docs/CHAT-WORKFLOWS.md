# Chat-based BranchMint workflows (design and migration)

BranchMint's native engine receives structured intent from the host LLM; it does not hard-code natural-language commands or assume all hosts provide local file access. The same signed local project profile is shared by CLI, portal and MCP.

## Terminal-free local setup (alpha.2)

Install the verified platform-specific BranchMint marketplace package in Codex through its plugin UI/chat installation flow. The bundle contains the native MCP runtime, Codex manifest and skill; no manual MCP JSON, terminal commands or source build are required. Raw GitHub source is not a native release package.

Ask “Set up BranchMint for this repo and branch, and open the dashboard.” The assistant inspects the exact host workspace, drafts the requested preferences, then calls open_branchmint with the draft ID. The tool starts an authenticated loopback portal, opens the default browser directly with its private session authorization, and returns a clickable local address without a bearer token. The same browser can open the chat link. Review the exact settings and click Confirm & continue. No file changes, background startup, email sends, or dependency updates are approved by setup.

A projectless chat can open the portal without a draft and select the Git root locally. A host workspace session can recognize newly confirmed projects for that same root without reconfiguring MCP. Other projects remain out of scope. Use a repository-scoped chat to scan from chat; use the portal for projectless sessions. The portal runs while the MCP session is alive; ask to open it again if the local process ends.

After setup, the Notifications screen opens. Choose Connect for a configured recipient, enter SMTP fields or provider credentials directly in the local browser, and review and save. The Rust vault stores the connection locally; credentials are never given to the model. Saving a connection does not verify SMTP delivery or authorize sending. The optional Send test email button reviews one exact recipient and sends a fixed connection-test message independently of dependency reports, with a durable one-test-per-credential receipt; no automatic retry on uncertain outcomes. Incomplete scans suppress update emails. pnpm v9 resolves the exact root importer and can compare public package versions after explicit package-name or scope consent; and integrity-only lock provenance is not eligible for automatic delivery. The public Alpha.9 release may offer separately reviewed selected updates for eligible exact root pnpm v9, Yarn Classic 1.22.22 and Bun 1.5.0 text lock v2 on Linux x64, through the authenticated local portal only. Alpha.11 candidate additionally qualifies exact Linux x64 Yarn Berry 4.19.0 metadata v10 in the separate local workflow. Chat scan/plan tools never apply changes; nested roots, other platforms, unsupported Berry scopes, Composer and NuGet remain report-only.

The private pilot remains under validation. Manual CLI remains an optional advanced fallback, not the recommended onboarding path.

## Discover commands in Codex

The plugin includes the following explicit workflow skills. In Codex desktop, type `/` and search **BranchMint**, or type `$` and select the matching skill. Codex CLI/IDE users can use `/skills` or the `$` picker. Select the actual namespaced entry the host presents. These are skills, not new built-in slash actions or raw MCP method aliases. Natural-language requests still work.

- `branchmint-help`: show the command list without side effects.
- `branchmint-dashboard`: open the secure local portal.
- `branchmint-setup`: configure the authorized repository and exact branch.
- `branchmint-scan`: fresh check against the saved permissions.
- `branchmint-report`: read the latest cached report (no scan).
- `branchmint-history`: read check history.
- `branchmint-plan`: draft selected dependency updates; separate local approval required.
- `branchmint-notifications`: open the local notification settings.

If newly packaged skills do not appear, refresh the configured marketplace or install the new native package and restart the desktop app. Plugin release updates are distinct from project dependency updates. For an explicit plugin-version request, open the local dashboard and direct the user to Settings > BranchMint plugin updates. The person enables permission and clicks Check for plugin updates, or separately opts in to daily/weekly checks using the already-running local background checker. One unread version notice is shown locally until dismissed. No chat/MCP tool performs the network check, starts a service or installs anything. Results show public HTTPS metadata only, not a verified signature. A locally staged package is not a remotely managed release feed; do not assume automatic upgrade or release notifications. Codex supports marketplace refresh and Git-/npm-backed marketplace sources for private distribution, subject to host support and authentication. See the [official packaging guide](https://developers.openai.com/plugins/build/plugins) and [desktop command reference](https://learn.chatgpt.com/docs/reference/slash-commands).
## Current repository and branch

- English: "Configure BranchMint for this repo and this branch", "Show updates for the current branch".
- Roman Gujarati: "aa repo ane aa branch configure kari de", "aa branch ma kaya package update available chhe?"
- Gujarati: "આ repo અને આ branch માટે BranchMint setup કર", "હાલની branchના package updates બતાવ".
- Hindi: "इस repo और इस branch के लिए BranchMint setup करो", "इस branch की dependency update report दिखाओ".

Resolve these expressions as references to the user's current workspace, NOT a guessed path or the plugin's installation directory. Use a host-provided trusted local working directory or explicit workspace roots and Git's exact repository root/current branch. For detached HEAD, multiple possible workspace roots, no Git repository, or a remote-only host without a local connection, explain the ambiguity and ask the user to choose. Display repository root, exact branch and proposed settings before local confirmation. Do not register arbitrary folders or broaden authorized branches without consent.

## Setup in chat

Example: "Configure this repo and this branch; check every 3 hours; copy global notification settings."

1. Resolve and show the exact local Git root and branch. Identify an existing registered profile if there is one.
2. Ask only for missing choices: automatic check on/off, interval 1/3/6/12/24/168h, and independent notification settings (none, project-specific, or global copy).
3. Present a locally reviewable configuration draft, including registry lookup permission and scoped packages.
4. Save only after the user explicitly approves the exact configuration. The local browser portal is the default confirmation surface; general model tool calls are not approval. Do not send real notification messages or install OS services merely by saving configuration.

## Report in chat

Example: "Show the latest report for this repo" or "Fresh check for this branch."

- Use the latest signed local report for the exact registered project and branch, showing checked time, commit, stale/dirty/incomplete status, category, current installed version, wanted/latest and patch/minor/major.
- When asked to perform a fresh check, call the native scanner directly, subject to saved project/registry permissions. Return bounded pages rather than loading an entire large report into LLM context.
- Routine scans and scheduler use the deterministic Rust engine, not an LLM.
- Only locally approved exact package versions can be upgraded. Source changes require separate minimal reviewed candidate and trustworthy isolated validation.
- If the machine is off, scheduled checks stop. On startup, one catch-up scan runs if overdue, then the normal interval resumes. Missed hourly timers are never replayed individually.
- Web/mobile LLM without an authenticated local bridge cannot see local-only repositories or reports. Be explicit, not misleading.

The chat workflow must be tested through each supported MCP host; natural-language examples guide the LLM, but cannot guarantee every client provides workspace context, roots, approval affordances or background process access.
