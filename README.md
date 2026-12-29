<p align="center">
  <img src="docs/assets/showcase.png" alt="BranchMint by CodeSmith: desktop product showcase" width="100%">
</p>

<p align="center">
  <strong>Local-first dependency maintenance for developers and AI-assisted coding.</strong>
</p>

<p align="center">
  <a href="#project-status"><img alt="Development preview" src="https://img.shields.io/badge/status-development%20preview-E6A85A?style=flat-square"></a>
  <a href="#architecture"><img alt="Rust core" src="https://img.shields.io/badge/core-Rust-DEA584?style=flat-square"></a>
  <a href="#screenshots"><img alt="React portal" src="https://img.shields.io/badge/portal-React%20%2B%20Rust-48C6A0?style=flat-square"></a>
  <a href="#supported-ecosystems"><img alt="npm" src="https://img.shields.io/badge/ecosystem-npm-CB3837?style=flat-square"></a>
  <a href="#token-usage"><img alt="Zero LLM tokens for native scans" src="https://img.shields.io/badge/native%20scans-0%20LLM%20tokens-199B78?style=flat-square"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#token-usage">Token usage</a> ·
  <a href="#privacy-and-data">Privacy</a> ·
  <a href="#connect-an-ai-assistant">AI integration</a>
</p>

> **Alpha.11 prerelease (v0.1.0-alpha.11)** — [Install notes and release assets](https://github.com/codesmith-official/branchmint/releases/tag/v0.1.0-alpha.11). Native npm on Linux x64 can update the exact reviewed manifest and lock while unrelated staged, unstaged and untracked work stays untouched. Exact Linux x64 Yarn Berry 4.19.0 metadata v10 joins the supported native manager lanes. Source fixture paths are shortened for Windows checkout. Qualification and host proof: All four native platform builds, Linux native integration (including the signed dirty npm apply and exact Yarn Berry workflow), and universal marketplace assembly passed [CI #37](https://github.com/codesmith-official/branchmint/actions/runs/52466000512). The downloaded release package passed independent exact-byte verification and isolated Windows Claude Code 2.1.322 marketplace install/MCP connection. The release is unsigned; use a disposable test repository first.

> **Previous Alpha.9 prerelease (v0.1.0-alpha.9)** — [Install notes and verified release assets](https://github.com/codesmith-official/branchmint/releases/tag/v0.1.0-alpha.9). All four native platform builds, universal marketplace assembly, real Linux npm framework upgrades, explicit local HTTPS npm registry workflow and direct pnpm v9, Yarn Classic and Bun native upgrade proofs passed CI [#28](https://github.com/codesmith-official/branchmint/actions/runs/52449628997). Windows Claude Code installation and MCP connection passed in an isolated configuration. The release is unsigned; use a disposable test repository first. Actual office Linux/macOS Claude UI and real provider delivery remain separate checks.

**Alpha.7 changes:** corrected Linux systemd WorkingDirectory syntax; the exact stopped legacy BranchMint service can be repaired with explicit Start or Enable, never by replacing a conflicting service. Mixed npm lockfiles now have local blocker details and a strictly independent public leaf draft workflow. Mixed-lock drafts are review-only and cannot be applied by BranchMint; fully public supported root npm upgrades retain the existing approval and validation path. See [mixed npm lockfiles](docs/SOURCE-ALPHA-GUIDE.md#mixed-or-unverified-npm-lockfiles).

## Dependency updates without the guesswork

BranchMint checks the manifest and lockfile on the **exact local Git branch you choose**. See patch, minor and major updates, decide which versions to approve, and validate the selected changes before applying anything. The native Rust engine does the routine work; AI is optional.

| **0** native LLM tokens | **200** recent checks | **6** schedule intervals | **11** notification adapters |
| :---: | :---: | :---: | :---: |
| For local dependency scans | Per exact project and branch | From hourly to weekly, plus manual | Optional and authorization-gated |

- **Stay on your branch.** No automatic checkout switching, unrelated package upgrades or hidden cloud repository copies.
- **Stay in control.** Approve exact versions, validate them in isolation and review compatibility changes only when needed.
- **Stay informed.** Local reports, scheduled checks and optional team digests; no automatic commit, push or deployment.


## Quick start

### First use (installed native package)

Install the matching verified native package through the available local marketplace, then in a chat for your local Git repository say **"Open BranchMint"** or **"Set up this repo and branch"**. No manual terminal/MCP configuration is needed for the bundled native package. BranchMint detects the accessible repository and current branch, opens the local browser, and returns the loopback link. Pick the exact branch and review preferences once. Manual checking and no registry/network access are safe starting defaults; opt in to scheduled checks (24h recommended) and public package names only if desired. Saved scope permission is reused; newly unverified names are skipped. Notifications and source updates remain separate approvals.

Say **"BranchMint help"**, **"Fresh scan"**, **"Last report"**, **"Check history"**, **"Review selected updates"** or **"Open notifications"** (English, Gujarati and Roman Gujarati supported by the skill instructions). Host-provided skill picker entries may vary; use natural language if not shown. Reports distinguish locked, wanted, latest, recommended, unchecked and stale/dirty results. Eligible root npm upgrades can be approved; on Linux x64, qualified exact root pnpm v9, Yarn Classic, Yarn Berry 4.19.0 and Bun updates use the separate authenticated local Manager workflow. For mixed/private npm, open **Use local npm registry configuration**. When unrelated local work is present on Linux x64, select the checked-out branch, choose **Check committed files**, then **Prepare updates with unrelated local changes**. See [local npm workflow and limits](docs/LOCAL-NPM-REGISTRY.md). Other manager capability states and limits are shown separately. A local dashboard link does not work from other devices; Plugin release checks are separate from dependency scans: in Settings, enable BranchMint plugin updates and click Check for plugin updates, or separately opt in to daily (recommended) or weekly checks through the existing local background checker. The dashboard shows one persistent unread version notice until dismissed, labels unsigned GitHub release metadata and never downloads or installs an update. Publisher signing and external version alerts remain future work.

### Claude Code marketplace

Install the **Alpha.11 prerelease** from the canonical public marketplace. Claude Code 2.1.275 or newer supports this one command:

```text
/plugin install branchmint --marketplace codesmith-official/branchmint
```

Or use the two-step equivalent:

```text
/plugin marketplace add codesmith-official/branchmint
/plugin install branchmint@codesmith
```

Marketplace registration alone does not install the plugin. The default catalog pins the exact reviewed [Alpha.11 distribution](https://github.com/codesmith-official/branchmint/tree/distribution/claude-v0.1.0-alpha.11) to one immutable Git commit. The combined MCP bundle automatically selects Windows x64, Linux x64, Intel macOS or Apple Silicon macOS; Windows/Linux ARM64 are not supported. No manual MCP settings or separate runtime download are needed.

Already using an older BranchMint version? Refresh the CodeSmith marketplace and use Claude Code's plugin update option, or uninstall/reinstall BranchMint if it cannot update. Start a fresh session in a disposable test Git repository and try `/branchmint:branchmint-help` or say "Open BranchMint". Preserve host trust prompts. Git is required for Git projects, and actual npm validation uses trusted project tools. For manual archive verification and offline extraction, see the [prerelease assets](https://github.com/codesmith-official/branchmint/releases/tag/v0.1.0-alpha.11) and [marketplace release workflow](docs/UNIVERSAL-CLAUDE-MARKETPLACE.md).


<details>
<summary><strong>Build and run from source (Windows / macOS / Linux)</strong></summary>

### 1. Build the native source alpha

You need Git, Rust/Cargo and a supported platform linker to build the native binary. Node/npm are needed for the React build and when validating npm projects; the native scanner and local MCP server themselves do not require Node.

To inspect or build the reviewed public source, use a terminal in its local clone:

```bash
git clone https://github.com/codesmith-official/branchmint.git
cd branchmint
bash scripts/build-native.sh
bash scripts/branchmint-native.sh --help
```

On Windows, use Git Bash with a working Rust toolchain, or use the locked Cargo commands in the [source guide](docs/SOURCE-ALPHA-GUIDE.md#installation-source-alpha). The source installer does not silently install compilers, change global PATH or register a startup service.

### 2. Open the portal

Build the React assets once and launch the Rust HTTP server:

```bash
npm ci --ignore-scripts
npm run portal:build
bash scripts/launch-portal.sh
```

Open the local URL printed by the launcher. Keep the URL fragment private; it contains the session token. Rust serves the compiled assets directly on the loopback interface, without a Node web server. The portal is currently accessible only on the computer running the engine; remote or phone access has not been implemented.

### 3. Choose a project and check

1. Add a project, browse or paste its repository path, then validate the exact branch.
2. Set manual or automatic checks, optionally copy the global notification preferences, and review the setup.
3. Click **Check updates**, select package versions and review your approvals.
4. Prepare and validate the selected changes. Apply locally only after reviewing the result.

For command-line workflows, see [CLI setup, approvals and history](docs/SOURCE-ALPHA-GUIDE.md#configure-a-project).

</details>

See [AI host integration](#connect-an-ai-assistant) for local MCP configuration and current host support.


## How it works

<p align="center">
  <img src="docs/assets/workflow.gif" alt="Animated workflow: choose local branch, Rust scan, human approval, isolated preparation and tests, optional AI repair, verified local apply and notification history" width="100%">
  <br><sub>Illustrated engine workflow. Native steps are deterministic; the optional AI branch uses your connected host only if you request it.</sub>
</p>

<details>
<summary><strong>Under the hood: each of the seven stages</strong></summary>

| Stage | Behind the scenes |
|---|---|
| **1 · Configure** | Rust verifies the canonical local Git path, actual branch and framework. Project preferences and the schedule are bound to the chosen scope. |
| **2 · Scan** | Read the selected committed manifest/lockfile; distinguish declared, locked, wanted and latest. Public npm metadata is opt-in. Dirty working-tree inspection is read-only. |
| **3 · Approve** | Select exact package IDs and versions. A signed plan binds repo, branch, commit and evidence; stale or tampered approvals are rejected. |
| **4 · Prepare** | Resolve the approved packages in a disposable snapshot. Run explicitly authorized baseline and updated package/project checks; never mark a failing validation as passed. |
| **5 · Repair if needed** | Inspect compatibility impact. A connected AI assistant can propose a narrowly scoped candidate. You review it; Rust validates the candidate in isolation again. |
| **6 · Apply locally** | Verify the selected worktree and confirmation. Ordinary updates require a clean checkout; Alpha.11 adds a separate exact Linux x64 npm lane for unrelated changes (see limits below). Apply only validated files; no automatic commit, push, merge or deployment. |
| **7 · Keep history** | Persist the signed report and check outcome. An optional worker runs scheduled checks and can notify approved recipients. |

</details>

A failed, incomplete, dirty or stale report must not authorize an upgrade. Project scripts run in an isolated snapshot, **not a hardened security sandbox**; only permit trusted scripts.

## Token usage

**BranchMint does not call a language-model API itself.** Routine checking is performed by Rust and the usual local tools; no AI subscription or API-key is required just to run the native scanner. If you use a hosted AI assistant, its conversation and tool context can still count toward that provider's usage.

| Task | LLM token usage |
|---|---|
| Portal or CLI project/branch setup | **0** from BranchMint |
| Manual or scheduled dependency scan, including authorized npm metadata lookup | **0** |
| Compare versions, generate reports, record history, calculate update type | **0** |
| Native plan, approval, package resolution, lint/test/build or local application | **0** from BranchMint |
| Local scheduler, catch-up, deduplication, authorized notifications | **0** |
| Ask an AI assistant to configure a project or display a report through MCP | **Host tokens** for conversation, tool calls/results; Rust scan itself remains zero |
| Ask AI to explain risks, review code or propose a compatibility patch | **Host tokens** if the assistant handles that request |
| Review, revalidate or apply an existing candidate through portal/CLI | **0** from BranchMint |

No fixed token cost is advertised. The optional host model, report size, conversation history and repair complexity determine its usage; package downloads and normal network traffic are separate from LLM tokens. Native project scripts can have their own external behavior, including their own API calls.

## Privacy and data

**No BranchMint-hosted cloud backend. No mandatory cloud account.** The project registry, check history, signed scans, approvals, local schedules and repair artifacts are stored on your computer. There is no automatic repository upload or sync to a BranchMint service.

| Data / action | Where it stays or goes |
|---|---|
| Local Git repo path, source, manifest, lockfile, working-tree state | Local filesystem; native scans do not upload source to an LLM or npm registry. |
| Scan results, previous reports, project preferences, approvals, local worker state | Local signed application state. |
| Provider credentials | Protected local OS credential vault; not stored in project JSON, logs or the Git repo. |
| Public package metadata | With permission, eligible public package names go to npm. Private, custom, mixed or unverified package origins are withheld. |
| Package preparation | Approved npm resolution/downloads and trusted scripts may use network services; inspect your project's scripts and policies. |
| Optional team notification | Only the configured, separately authorized provider/recipient receives the relevant notification payload. |
| Optional AI chat/MCP | The selected host receives requested, scoped tool results. A repair request may expose affected code/context to that host. Its processing and retention policies apply. |

The portal is loopback-only with exact host/origin and bearer-token validation. The MCP server is local stdio with an explicit workspace/project scope. Do not share the local URL token, credentials, or a report containing sensitive project information. No claim is made that all work is offline once you enable registry access, external AI or notifications.

## Screenshots

The overview and history screenshots below use the built-in sample-data preview. Setup, preferences and upgrade dialogs come from actual browser interactions against disposable local repositories. Local filesystem paths are masked; notification addresses are fictitious and no messages were sent.

<details>
<summary><strong>Project setup — repository, schedule and review (3 screenshots)</strong></summary>

<table>
  <tr>
    <td width="50%"><img src="docs/assets/setup-repository.png" alt="Repository and exact branch setup"><br><strong>1. Repository and branch</strong><br><sub>Browse, validate the local Git repo and select its branch.</sub></td>
    <td width="50%"><img src="docs/assets/setup-preferences.png" alt="Project schedule and notification preferences"><br><strong>2. Preferences</strong><br><sub>Set the checking interval and notification preferences.</sub></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><img src="docs/assets/setup-review.png" width="65%" alt="Review and confirm project setup"><br><strong>3. Review and save</strong><br><sub>Confirm the exact project and scope. Nothing is installed or sent by saving.</sub></td>
  </tr>
</table>

</details>

<details>
<summary><strong>Approval, preparation, compatibility and application (4 screenshots)</strong></summary>

<table>
  <tr>
    <td width="50%"><img src="docs/assets/approval.png" alt="Review exact selected package versions"><br><strong>Approve exact updates</strong></td>
    <td width="50%"><img src="docs/assets/prepare.png" alt="Separate consent to prepare and run trusted checks"><br><strong>Prepare in isolation</strong></td>
  </tr>
  <tr>
    <td><img src="docs/assets/validation.png" alt="Compatibility result and explicit local apply confirmation"><br><strong>Validate and review</strong><br><sub>Baseline and updated checks must pass.</sub></td>
    <td><img src="docs/assets/applied.png" alt="Verified local apply completed"><br><strong>Apply locally</strong><br><sub>Only the approved dependency changed in the live test fixture.</sub></td>
  </tr>
</table>

</details>

### Check history

<p align="center"><img src="docs/assets/check-history.png" alt="Branch-specific check history showing dates, manual or scheduled source, result, packages, updates, unchecked count and duration" width="100%"></p>

Every real check attempt is recorded: manual, scheduled, AI-chat or read-only working-tree. Filter by branch, source and outcome. Inspect the original report without granting approval from an old result.

<details>
<summary>Open a historical report preview</summary>

<p align="center"><img src="docs/assets/historical-report.png" alt="Historical dependency report with exact saved package versions" width="70%"></p>

The latest 200 attempts per exact project/repository/branch are visible. Failed and deferred attempts without a report do not fabricate zero counts; idle polls do not create fake checks.

</details>

<details>
<summary><strong>Team notifications and global preferences (2 screenshots)</strong></summary>

<p align="center"><img src="docs/assets/project-notifications.png" alt="Project notification overview with connection, delivery and queue preview controls" width="100%"></p>
<p align="center"><img src="docs/assets/global-notifications.png" alt="Global notification manager with example developer recipient, channel, frequency, manager digest and event selectors" width="84%"></p>

Configure project preferences or copy a global preset. Choose developer/manager roles, update/completion/failure events and digest frequency. Email, Slack, Teams, Google Chat, Discord, Telegram, Mattermost, Rocket.Chat, Webex, Matrix and custom HTTPS are supported by the alpha adapters; real provider delivery remains a release test gate.

Credentials are entered through the local terminal and stored in the OS credential vault, never pasted into project settings or chat. Actual delivery requires separate authorization.

</details>

<details>
<summary><strong>Light and dark desktop themes (2 screenshots)</strong></summary>

<p align="center"><img src="docs/assets/dashboard-light.png" alt="Light theme dependency dashboard" width="100%"></p>

<p align="center"><img src="docs/assets/dashboard-dark.png" alt="Dark theme dependency dashboard" width="100%"></p>

</details>

## Scheduler

Choose manual checks or automatic intervals: **1, 3, 6, 12, 24 or 168 hours** per project. The local worker does not upgrade packages. When the PC is off, checks pause; when the worker resumes, it performs at most one catch-up scan for each due project and then resumes the normal interval. No flood of missed checks.

<p align="center"><img src="docs/assets/background-checker.png" alt="Background checker settings and catch-up behavior" width="74%"></p>

Local startup registration is opt-in and separately confirmed. The Windows, macOS and Linux adapters exist; real startup behavior on every OS still needs end-to-end verification. See [scheduling and notifications](docs/SOURCE-ALPHA-GUIDE.md#scheduler-and-notifications).

## Connect an AI assistant

**Codex chat-first setup (alpha.2).** Install the matching verified native BranchMint marketplace package, then ask “Open BranchMint and set up this repo.” The plugin starts a local browser portal and provides a clickable local link; the user reviews setup and connects email in the browser, without editing MCP JSON or opening a terminal. Credentials remain in the OS credential vault, not the chat or project files. Projectless sessions can use the portal; repository-scoped sessions can access only locally authorized projects in their current workspace. See [chat setup](docs/CHAT-WORKFLOWS.md) and [private pilot installation](docs/PILOT-INSTALL.md).

BranchMint's local MCP server lets a coding host request structured reports and draft configurations or repair candidates. The **Rust core remains the authority** for validating paths, branch existence and signed plans. Chat tools cannot approve changes, install packages, apply files, enable startup or perform real sends.

The [Claude Code marketplace setup](#quick-start) is documented above. A public Claude directory listing is intentionally outside the current alpha.

### Other MCP-capable local coding hosts

Configure your host's supported local stdio transport, using the absolute native binary path:

```json
{
  "mcpServers": {
    "branchmint": {
      "command": "/absolute/path/to/branchmint-native",
      "args": [
        "mcp", "/absolute/path/to/local-state",
        "--workspace", "/path/to/sample-repo",
        "--project", "sample"
      ]
    }
  }
}
```

This is a standard local transport example, not a claim that every host accepts the same config. Both GitHub source registration routes and a packaged Windows Claude Code MCP connection were verified. The Desktop MCPB schema and launch were verified; actual Desktop Chat UI, ChatGPT/Codex and other host installations remain release gates. Browser/mobile-only chats need a separately authenticated bridge to local files; that remote integration is not released.

Try a natural-language request in your usual language:

- "Set up BranchMint for this repository and the current branch."
- "Show the latest dependency report for feature."
- "Show my last five scheduled checks."
- "Aa repo ane aa branch configure kari de."

Your host LLM interprets the wording; Rust validates the exact path and branch, and requests local confirmation for setup. See [chat workflows](docs/CHAT-WORKFLOWS.md).

## Supported ecosystems

| Area | Current scope |
|---|---|
| Git | Local repositories, regardless of remote: GitHub, Bitbucket, GitLab or no remote |
| npm | Root package.json / npm lockfile v2/v3 public scan and eligible direct approval; standard v3 mixed/private updates use the separately reviewed local npm registry lane. On Linux x64, an exact unchanged committed package pair can be updated alongside unrelated edits. Unsupported sources, graphs and relevant package/config edits remain blocked. |
| pnpm | Root lockfile v9 reports; Linux x64 supports approval-bound exact selected upgrades with an installed local pnpm v9 and exact committed packageManager pin. Windows/macOS and other lock versions remain report-only. |
| Composer | Tracked PHP/Composer manifests and locks report separately; no production upgrade execution. |
| Yarn | Classic v1 and supported Berry metadata 4/6/8/10 reports; Linux x64 enables exact root Yarn Classic 1.22.22 and separately qualified Berry 4.19.0 metadata v10 selected upgrades. Other scopes/platforms remain report-only. |
| Bun | Supported text lock v1/v2 reports; Linux x64 enables exact root Bun 1.5.0 text v2 selected upgrades only. Other platforms/lock kinds remain report-only; binary locks unsupported. |
| NuGet | Tracked supported project lock snapshots, listed stable public catalog reporting; no production upgrade execution or proven source/compatibility from lock alone. |
| Mixed roots | Separate report groups and exact-name permissions per ecosystem; nested Node and additional managers are report-only. |
| Security advisory feeds | Not implemented; engine dependencies audited separately. |
| Platforms | Windows x64, Linux x64 and Intel/Apple Silicon macOS verified native package targets; Windows universal Claude install verified. |

## Architecture

```mermaid
flowchart TD
  A["React portal / CLI"] --> C["Native Rust core"]
  B["Optional AI chat"] --> M["Scoped MCP (local stdio)"]
  M --> C
  C --> G["Exact Git snapshot + npm adapter"]
  C --> H["Signed local state + history"]
  C --> P["Human-approved plan"]
  P --> V["Isolated preparation and validation"]
  V -->|Checks pass| R["Review and explicit local apply"]
  V -->|Repair required| X["Optional AI candidate; human review"]
  X --> V
  H --> S["Local scheduler and notification queue"]
  S --> N["Authorized recipients only"]
```

Rust owns the scanning, approval, state, scheduler and upgrade rules. React + TypeScript own presentation; Vite builds local assets, and the native HTTP server serves them. The previous JS implementation is retained as the regression reference, not as the intended native runtime.

- [Native Rust migration](docs/RUST-MIGRATION.md)
- [Portal architecture and verification](docs/PORTAL-RUST-REACT.md)
- [Notification engine](docs/NOTIFICATION-ENGINE.md)
- [Distribution and installation](docs/DISTRIBUTION.md)
- [Private pilot install](docs/PILOT-INSTALL.md) and [release-readiness evidence](docs/RELEASE-READINESS.md)
- [Full source-alpha CLI guide](docs/SOURCE-ALPHA-GUIDE.md)

## Measured locally

The native executable's startup was measured against the retained JavaScript reference on the same Windows machine, using the existing benchmark script.

| Measurement | Native Rust | JS reference |
|---|---:|---:|
| Median process startup + --help (5 measured runs, warm-up excluded) | 44 ms | 327 ms |
| Optimized native executable | 11,319,296 bytes (10.8 MiB) | Not comparable |

These are local startup measurements, **not** a full-scan, RAM or network-speed benchmark. Reproduce with node native/benchmark.mjs after building the optimized native binary.

## Project status

| Capability | Status |
|---|---|
| Native scan, exact approval, validation and interrupted-apply recovery | Implemented and fixture-tested |
| Local scheduler, multi-project settings and history | Implemented and fixture-tested |
| React portal with compact counters, themes, responsive layout | Actual Windows browser/API tests passed |
| Local MCP / Claude marketplace source structure | Both source registration routes; actual Windows packaged Claude Code MCP connection passed |
| Windows x64 private pilot ZIP and Desktop MCPB | Checksum, packaged API and SDK validated; unsigned Desktop UI pilot pending |
| Actual provider connections and sends | Adapter/transport fixtures tested; fresh real-provider verification pending |
| Cross-platform real startup, actual client installation, signed release bundles | Linux unit syntax verified; Windows Claude Code install and connection passed. Real office Linux/macOS Claude UI, startup activation and signing remain pending. |
| Alpha.9 distribution | Published unsigned prerelease; four-platform CI + native upgrade integration, universal artifact verification and Windows Claude Code install passed; no attestation. |
| Alpha.11 distribution | All four native platform builds, Linux native integration (including the signed dirty npm apply and exact Yarn Berry workflow), and universal marketplace assembly passed [CI #37](https://github.com/codesmith-official/branchmint/actions/runs/52466000512). The downloaded release package passed independent exact-byte verification and isolated Windows Claude Code 2.1.322 marketplace install/MCP connection. |

Alpha.9 passed all four native target packages, universal assembly, seven live Linux npm framework upgrades, the mixed-lock public-leaf draft, the consented local-registry npm version lookup and exact public/private update, and direct Linux pnpm v9, Yarn Classic and Bun approval workflows. The mixed-lock leaf draft remains review-only; the separate local npm workflow can apply verified exact selected updates with explicit approval and trusted checks. The direct Yarn Berry archive/cache proof also passed, but its user-facing gate was disabled in Alpha.9. Composer, NuGet and other alternate-manager platforms remain report-only. These results are not production certification.

## Development

```bash
npm ci --ignore-scripts
npm run sanity
npm run sanity -- --live
npm run hooks:install
```

The mandatory pre-push workflow checks the clean commit, whitespace, high-confidence credential patterns, React production build/typecheck, JS regression, Rust format/Clippy/locked tests, MCP, scanner parity, and Rust portal HTTP behavior. Live fixtures use disposable trusted repositories. See [verification](docs/VERIFICATION.md). The workflow GIF and product showcase are reproducible with [render-workflow.py](docs/render-workflow.py), [render-showcase.py](docs/render-showcase.py) and Pillow. See [README design references and media reproduction](docs/README-DESIGN-NOTES.md).

## License

MIT; see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

<p align="center"><strong>BranchMint by CodeSmith</strong><br><sub>One branch at a time. Only the changes you approve.</sub></p>

### Dashboard troubleshooting and local project management (development changes)

- A dirty selected checkout can show detected updates, but cannot authorize approval. Unchecked packages remain unknown; an incomplete or stale report cannot approve changes. Resolve local changes yourself and choose Recheck branch; BranchMint does not commit, stash, discard, or switch branches.
- Edit project and Remove project are labeled local controls. Removing the reviewed registration stops its eligibility for scheduled checks and delivery while preserving Git files, branches, commits, local histories, recovery records and credentials. Busy operations or unfinished recovery block removal.
- Linux background checker status separately describes the service registration, enabled state and running/failed state. After reviewing the diagnostics and explicit local confirmation, Start or Restart is available when appropriate. It never silently changes startup settings. Other OS-specific controls retain their existing behavior.
- Read the [publisher provenance design](docs/PROVENANCE-DESIGN.md) for the proposed next-release artifact verification process. Current native binaries are unsigned; a checksum alone is not publisher verification. Do not ignore the host's trust warning.
### Mixed Node + PHP repository reporting

The report can separate the repository-root Node dependencies, tracked nested Node roots (such as frontend), and Composer roots (such as backend Laravel). A Composer-only branch does not need package.json. Review overall coverage and each group's counts and locked/wanted/latest/candidate values; report-only candidates are not validated upgrades. Root npm and nested Node use independent opt-in, with public-origin provenance checks. Composer requires exact individually reviewed public package names, known source/distribution provenance and bounded Packagist metadata verification. No prior npm permission authorizes Packagist. Additional ecosystem lookups run manually; existing scheduled checks and outbound notification payloads remain root npm only. See [Composer reporting design](docs/COMPOSER-REPORT-DESIGN.md).

### Additional package manager reporting and limits

Yarn Classic v1 and supported Berry metadata 4/6/8/10 locks, Bun text lockfile v1 or v2/configVersion 1, and NuGet tracked project lock snapshots now have separate read-only reporting. Yarn/Bun require individually reviewed exact package names for public npm metadata, separately per manager; NuGet requires exact lowercase package IDs for the listed stable public catalog, which cannot prove actual source feed or compatibility. Yarn Classic and Bun have the qualified Alpha.9 Linux x64 root upgrade lane; Alpha.11 adds exact Berry 4.19.0 metadata v10. NuGet and other Berry scopes/platforms remain report-only. No additional-manager automatic schedule or notification payload. Binary bun.lockb, unsupported/shared workspace or custom registry, complex constraints and unresolved locks stay unknown. See [Yarn/Bun limits](docs/YARN-BUN-REPORT-DESIGN.md) and [NuGet limits](docs/NUGET-REPORTS.md). More ecosystems remain planned, not supported by this implementation.

## Alpha.8: local npm registry workflow

Alpha.8 adds explicit, review-bound native npm version discovery and selected exact-version updates using supported local HTTPS registry/token configuration. It does not perform scheduled private lookups or automatically apply changes. See [Local npm registry workflow and limits](docs/LOCAL-NPM-REGISTRY.md) for setup, credential handling, exact diff, trusted checks and recovery. See the Alpha.9 section for the qualified Linux x64 alternate-manager lane and remaining report-only scopes.

## Alpha.9: native Linux alternate Node manager upgrades

Alpha.9 enables Linux x64 root pnpm v9 (direct qualification tested 9.15.9), Yarn Classic 1.22.22 and Bun 1.5.0 text lock v2 after exact direct public registry qualification. Windows/macOS alternate managers, Yarn Berry, Composer and NuGet remain report-only. Review an exact installed local runtime and bundle, exact packageManager pin and fresh clean root report; selected packages use native pnpm update, Yarn Classic upgrade or Bun update, with independent source/lock verification, frozen baseline/candidate checks, explicit apply approval and durable recovery. A runtime identity hash is not publisher certification. Private/custom registries, workspaces and unsupported locks are not enabled in this lane. Exact direct integration and release artifact verification passed CI #28. Berry was report-only in Alpha.9 despite its generalized direct archive/cache proof; see the Alpha.11 section for its later qualification.

## Alpha.11: native npm updates with unrelated local edits, exact Yarn Berry, and shorter fixture paths

Alpha.11 adds Linux x64, exact committed `yarn@4.19.0`, Berry lock metadata generation 10/cacheKey 10c0 only. Every direct stable unscoped public leaf requires explicit exact-name lookup consent; each selected target version requires separate exact review. The entire pinned source/target version set is signed and verified. The actual installed native Yarn manager runs `yarn up --exact --mode=skip-build` in a temporary checkout, with independently authenticated npm tarballs and actual Yarn cache ZIP equivalence, frozen baseline/candidate and separately approved trusted checks, signed two-file apply and durable interrupted recovery. Ranges, transitive/peer/optional graphs, scoped packages, workspaces, custom/private sources and other platforms remain report-only. No automatic updates. Shorter captured test fixture paths preserve byte-identical evidence while removing the verified legacy Windows checkout length issue at the tested long isolated prefix. The default marketplace pins the exact verified Alpha.11 universal distribution.

**Local npm with unrelated edits (Linux x64):** select the exact checked-out branch, choose **Check committed files**, then **Prepare updates with unrelated local changes**. The committed dependency files and current tracked manifest/lock must match, with no relevant staged changes, competing locks, or changed project npm configuration. Select up to 100 direct packages in one exact reviewed plan; optionally authorize native local version lookups in separate batches of at most 20 names, each with its own explicit consent. The installed native npm resolves and validates a temporary committed snapshot. Uncommitted code is not included in tests. After a separate review and final apply confirmation, BranchMint makes journaled atomic replacements of only the two exact reviewed package files, preserving unrelated Git index, tracked and untracked work. Do not edit the package pair during application. Uncertain writes use signed recovery; conflicts fail closed. No stash, commit, branch switch, discard, push or automatic updates. The optional preview-only lane can never apply; unsupported platforms retain ordinary clean application and preview-only for unrelated dirty changes. Once the pair changes, another dirty application requires the user to manage those package changes independently; BranchMint does not automatically commit them. [Local registry details and limits](docs/LOCAL-NPM-REGISTRY.md).
