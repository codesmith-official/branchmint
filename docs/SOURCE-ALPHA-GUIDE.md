# BranchMint source-alpha CLI guide
**by CodeSmith**

> Safe dependency updates for the branch you're actually working on.

[![Status](https://img.shields.io/badge/status-private%20alpha-orange)](#project-status)
[![Engine](https://img.shields.io/badge/engine-Rust-orange)](#architecture)
[![Ecosystem](https://img.shields.io/badge/ecosystem-npm-CB3837)](#support)
[![Interface](https://img.shields.io/badge/interface-CLI%20%2B%20MCP-6366f1)](#connect-an-ai-assistant)

BranchMint is a local-first, branch-aware dependency maintenance tool for developers and AI-assisted coding workflows. It checks the versions resolved on a selected branch, explains available updates and prepares only the exact versions a human approves. When an approved update breaks a compatibility check, it can draft a minimal repair without changing unrelated business logic.

## Project status

Private development alpha, v0.1.0-alpha.1. The native Rust engine, CLI, local MCP, notifications and scheduler are implemented, with Windows disposable-project validation. Cross-platform deployment, actual provider delivery, signed release artifacts and production certification remain release gates. Do not install on production repositories or enable notifications until you understand and authorize the scope. The existing JavaScript implementation is retained as a regression reference, not the intended native runtime.

| Feature | Native alpha |
|---|---|
| Choose multiple local repositories and exact branches | Implemented |
| npm dependency/lockfile reports and Patch/Minor/Major | Implemented |
| Exact-version approval, isolated preparation and direct file review | Implemented |
| Compatibility repair, validation and recover interrupted apply | Implemented |
| Ignore/update history, local signed state, latest cached report | Implemented |
| Scheduled checks, one catch-up after downtime | Implemented |
| Local team notification settings, 11 channel types, retries and deduplication | Implemented; synthetic transport tests |
| Scoped MCP chat reports and configuration drafts | Official SDK stdio fixture verified |
| Claude plugin + GitHub marketplace manifests | Local Claude validation passed |
| Windows/macOS/Linux startup adapter | Implemented; actual services not activated/tested on every OS |
| React + Rust portal | Local UI implemented; isolated browser and API verification |
| Public release, other ecosystems and remote authenticated MCP | Not released |

## Why BranchMint?

- **Branch-aware:** inspect exact Git branches without switching the current checkout.
- **Transparent:** distinguish declared constraints, locked versions, wanted/latest releases and recommended targets.
- **Human-controlled:** approval binds the selected repository, branch, commit, exact versions and source evidence. No automatic upgrades, commits, pushes or deployments.
- **Compatibility-first:** baseline and updated checks are separate. A failing update cannot be applied as validated. Minimal approved source repairs are allowed only when necessary.
- **Local-first:** normal scans use Rust, not an LLM service. Package-manager, Git and trusted project scripts still use their actual local tooling.
- **Client-independent:** use one engine through a native CLI, MCP-capable coding hosts and the local React + Rust portal.

## Installation (source alpha)

Prerequisites: Git, Rust/Cargo and a supported platform linker to build source. Node/npm are required to prepare and validate npm projects, and to run the development reference tests; the native scanner/MCP do not require Node. On Windows the Claude launcher also uses Git Bash. When Claude asks for Local launcher, set the actual Git for Windows bash.exe path (e.g. C:\Program Files\Git\bin\bash.exe), not the WSL bash alias.

```bash
git clone https://github.com/codesmith-official/branchmint.git
cd branchmint
bash scripts/build-native.sh
bash scripts/branchmint-native.sh --help
```

On Windows, use Git Bash with an already working Rust toolchain, or run the equivalent locked Cargo build directly in your approved terminal:

```powershell
cargo build --release --locked --manifest-path native/Cargo.toml
.\native\target\release\branchmint-native.exe --help
```

The installer never silently downloads a compiler, alters global PATH, enables OS startup or registers recipients. Release bundles will include platform native binaries with SHA-256 verification; this source alpha has not published those bundles. See [distribution](DISTRIBUTION.md).

## Open the local React + Rust portal

Build the frontend once during development: `npm ci --ignore-scripts`, then `npm run portal:build`. Use the native executable, not a Node web server:

```bash
branchmint-native host-portal /absolute/path/to/branchmint/apps/portal/dist
```

Alternatively run `bash scripts/launch-portal.sh` from the repository or packaged plugin root. Open the printed local URL; the fragment contains a private session token and must not be shared. The Rust server listens only on loopback and serves compiled React assets. Use the project wizard, exact branch selector, package report and approval review. Light, Dark and System themes are available; mobile layout uses responsive package cards. Demo previews use explicitly labeled non-operational synthetic data. Actual provider connection secrets are handled via the local terminal and OS credential vault; automatic notification delivery requires separate reviewed consent.

## Configure a project

Use the native executable directly or the launcher. Examples below use the name `branchmint-native`; replace it with the absolute binary path or `bash scripts/branchmint-native.sh` where necessary.

```bash
branchmint-native branches "/path/to/sample-repo"
branchmint-native scan "/path/to/sample-repo" feature
branchmint-native scan "/path/to/sample-repo" feature --public-npm
```

The first scan is offline/read-only; enable public npm lookups only for a trusted project and explicitly permitted package names. Add `--working-tree` to inspect uncommitted changes on the currently checked-out branch. Working-tree reports are read-only; approvals use committed snapshots.

To save a project and schedule, create a local JSON request:

```json
{
  "projectId": "sample",
  "name": "Sample App",
  "repo": "/path/to/sample-repo",
  "branch": "feature",
  "automaticCheck": true,
  "intervalHours": 3,
  "publicNpm": true,
  "allowedScopes": [],
  "replace": false
}
```

Use a real existing branch and path. On Windows JSON paths need escaped backslashes or forward slashes.

```bash
branchmint-native setup-draft --default setup.json
branchmint-native setup-confirm --default DRAFT_ID
branchmint-native host-local projects
branchmint-native host-local project-scan sample feature
branchmint-native host-local latest-report sample feature
```

The confirmation command must run in a local interactive terminal. Review the exact repository, branch, schedule and optional notification settings before entering the requested phrase. Use `local STATE_DIR` instead of `host-local` for isolated development fixtures.

## Check history

The portal's **Check history** view records actual manual, scheduled, AI-chat and read-only working-tree checks by exact project and branch. It shows the timestamp, result, duration, packages, updates and unchecked packages; failed and deferred checks never invent a zero-package report. Open a historical report to inspect its saved package rows without approving changes. History retains the latest 200 attempts per exact project/repository/branch. Idle, disabled and busy timer polls are not logged as checks; earlier unrecorded results are not fabricated.

You can also ask a connected local MCP host for check history or use:

```bash
branchmint-native host-local history sample feature
branchmint-native host-local history-report sample feature ATTEMPT_ID
```

## Approve and upgrade

1. Inspect the report. Choose individual package IDs and exact offered target versions.
2. Create a selection file, for example `[{"id":"dependencies:is-number","target":"7.0.0"}]`.
3. Draft a signed plan; review its exact scope. Approve only in an interactive local terminal.
4. Prepare the approved change in an isolated snapshot. Authorize trusted baseline/updated scripts explicitly; scripts are not a hardened security sandbox.
5. Review the prepared output; apply only to the correct clean worktree.

```bash
branchmint-native host-local plan SCAN_ID selection.json
branchmint-native host-local approve PLAN_ID
branchmint-native host-local prepare PLAN_ID RECEIPT_ID validate
branchmint-native host-local apply RUN_ID "/path/to/feature-worktree"
```

When validation fails, view `repair-context RUN_ID` and `impact PLAN_ID`. The MCP or local CLI can produce a reviewed candidate restricted to the affected sources. Use `repair-preview`, `repair-validate` and `repair-apply` to review and explicitly authorize the minimal compatibility fix. Recover an interrupted apply only with the matching run/worktree. Never commit or push changes automatically.

## Scheduler and notifications

Each saved project owns its schedule (1, 3, 6, 12, 24 or 168 hours), branch allowlist and notification settings. A global notification preset can be copied into a project. The worker skips stale, dirty or incomplete evidence. After the machine returns from an outage, it runs at most one catch-up scan per due project rather than replaying every missed timer.

```bash
branchmint-native host-local scheduler-status
branchmint-native host-local notifications-show
branchmint-native host-local notifications-preview sample
branchmint-native host-local worker-tick
```

The worker makes no package updates. Team notifications can use email, Slack, Teams, Google Chat, Discord, Telegram, Mattermost, Rocket.Chat, Webex, Matrix or custom HTTPS endpoints; secrets stay in an OS-protected credential store, not JSON or the repository. Each actual delivery or automatic-delivery policy requires separate informed local authorization. Set up a user startup service only with `startup-enable` and explicit confirmation; no OS settings are changed by the product setup draft. Provider integration and actual startup testing remain production release gates.

## Connect an AI assistant

### Claude Code / local desktop coding session

After reviewing the source and when repository access is available:

```text
/plugin marketplace add codesmith-official/branchmint
/plugin install branchmint@codesmith
```

On a supported modern Claude Code version the combined command is:

```text
/plugin install branchmint --marketplace codesmith-official/branchmint
```

The source marketplace manifest was validated locally. The source plugin launcher needs a verified release binary or approved local Rust build. A public plugin directory submission is intentionally out of scope. A direct repository link can be given to a coding assistant to follow these documented installation steps; the assistant must request local authorization where required.

### Other local MCP hosts

Use the client's supported local stdio configuration, pointing at the absolute executable. For instance:

```json
{
  "mcpServers": {
    "branchmint": {
      "command": "/absolute/path/to/branchmint-native",
      "args": ["mcp", "/absolute/path/to/local-state", "--workspace", "/path/to/sample-repo", "--project", "sample"]
    }
  }
}
```

If using the default local state, pass `--default` instead of its explicit path. The workspace and project IDs are locally authorized. The server does not expose unrelated repositories or credential destinations. Client-specific installation and actual host permissions differ. A web-only or mobile chat cannot automatically reach a local machine; a separately authenticated local bridge is required.

Ask in English, Gujarati, Roman Gujarati or your usual language, e.g. “aa repo ane aa branch configure kari de” or “Show the latest dependency report for feature.” The host LLM maps language to structured tools; Rust validates the actual path and exact Git branch and never guesses. MCP supports inspection, report pages, configuration drafts, plan drafts and repair candidates, **not approval, application, installs, startup or real sends**. See [chat workflows](CHAT-WORKFLOWS.md).

## Support

| Area | Scope |
|---|---|
| Git | Local repositories, independent of GitHub/Bitbucket/GitLab |
| npm | Root package.json and npm lockfile v2/v3 |
| Direct eligible updates | Public dependencies, devDependencies and optionalDependencies with verified registry provenance |
| Report only | Overrides, peer dependencies, ambiguous or unsupported specs |
| Not writable yet | Private registries, workspace/monorepo and other package managers |
| Operating systems | Windows native fixtures verified; macOS/Linux CI and user startup adapters included, real OS-service testing pending |
| Advisories | Package vulnerability feed not implemented; engine dependencies audited separately |

## Architecture

```text
AI host / local CLI / React portal
                   |
       Scoped local MCP / typed API
                   |
         Rust deterministic core
     scan -> plan -> approve -> prepare
        -> validate -> review -> apply
                   |
       Local signed state + scheduler
      OS credential store + providers
```

`native/` contains the Rust implementation and fixtures. `packages/core/`, `packages/runner/`, `apps/cli/` and `apps/mcp/` retain the prior JS regression implementation. See [architecture](ARCHITECTURE.md), [verification](VERIFICATION.md), and [Rust migration](RUST-MIGRATION.md).

## Security and privacy

- Use trusted repositories. An explicit local approval is required to run project scripts, update files or send team notifications.
- No package names are sent to the public registry without lookup permission and verified public lockfile provenance; custom/private/mixed/unverified origins are withheld.
- No source code is sent by the deterministic scan engine to an LLM or registry. A host may receive only requested scoped tool results; review its own privacy policies.
- No credentials in config, reports, Git or logs. Credential use must match the exact recipient and connection generation.
- No automatic branch switching, commits, pushes, deployments or upgrades. Incomplete scans never imply that all packages are current.

## Development

```bash
npm ci --ignore-scripts
npm run sanity
npm run sanity -- --live
npm run hooks:install
```

The mandatory pre-push check covers clean-tree verification, secret-pattern checks, React typecheck and production build, actual local portal HTTP checks, existing JS regression, Rust fmt/Clippy/locked tests, real SDK stdio and differential scan behavior, and opt-in public npm fixtures. All live fixtures run in disposable trusted repositories. The source defaults do not publish a public release. See [distribution](DISTRIBUTION.md).

## License

Private development repository. The owner has not chosen a public license or authorized public distribution yet.

### Mixed or unverified npm lockfiles

BranchMint refuses automatic preparation when any lock entry has a private, non-public or unverified origin. The resolver must never receive such a lockfile. In the local dashboard, a fresh committed root npm report can offer **Check draft candidates**. This screen lists specific blocking lock entry paths locally (no URLs, no notification payload). It can independently draft strictly isolated public leaf versions in npm lockfile v3. Select exact versions, review, and confirm the limited public metadata lookups. Nothing is installed; private package names are not queried, and all unrelated package records remain structurally unchanged.

The output is **review-only**, not a validated or installable guarantee. Save the private candidate files into a new BranchMint private state directory, then compare and validate using your authorized project tools in a disposable worktree before making any manual change. Do not share candidate files. If no isolated candidate qualifies, use your project's existing authorized package-management workflow. BranchMint will not apply this draft, bypass peer/transitive constraints, or automatically modify your source. Normal fully public npm approval, isolated validation and apply remain unchanged.

Native live QA selects named public npm and Linux framework fixtures. Separately approved cloud runtime, exact-client consent, and NuGet network probes are not silently selected or counted as passed. The NuGet probe requires an explicit --live-nuget invocation; guarded runtime fixtures require their own verified setup.

The native npm scan client handles large public abbreviated packuments with a separate 48 MiB decompressed streaming bound and 20,000 version-key cap. The legacy JavaScript reference client retains its smaller 8 MiB metadata limit; use the native packaged scanner for large packages such as Next.js. Exact release proof, repository file, and other registry limits are unchanged.
