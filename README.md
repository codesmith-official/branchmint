<p align="center"><img src="docs/assets/showcase.png" alt="BranchMint local dependency dashboard, showing example data" width="100%"></p>

<p align="center"><strong>Stay fresh. Stay in control.</strong><br>Branch-aware dependency maintenance for developers and AI-assisted coding.</p>

BranchMint checks the **exact local Git repository and branch you choose**, explains dependency updates, and prepares only changes you approve. Rust does the routine scans locally; an AI assistant is optional.

| Local-first | Human-approved | No BranchMint LLM API |
|---|---|---|
| No mandatory cloud account or source upload | No automatic upgrades, commits, pushes or deployment | Routine scans use 0 BranchMint LLM tokens; hosted chat has its own costs |

> **Alpha 0.1.0-alpha.4.** Intended for trusted test repositories. Packaged Windows x64, Ubuntu Linux x64, Intel macOS x64 and Apple Silicon ARM64 have native CI smoke evidence. Real host acceptance across platforms, actual provider delivery and signed update distribution remain pending. Not a production certification.

## Install in Claude Code

Choose the package matching your computer and use Claude Code's plugin marketplace commands. No separate Rust, Node, terminal extraction or manual MCP configuration is needed for the packaged native scanner. The host must be installed, and your machine needs Git, its system libraries and access to this repository. Windows uses the standard Visual C++ runtime/UCRT; Ubuntu x64 uses glibc and OpenSSL 3 system libraries. See the platform requirements in [installation](docs/PILOT-INSTALL.md).

| Your computer | Marketplace command |
|---|---|
| Windows 64-bit (Intel/AMD) | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-windows-x64` |
| Ubuntu Linux 64-bit (Intel/AMD) | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-linux-x64` |
| Intel Mac | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-macos-x64` |
| Apple Silicon Mac (M-series) | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-macos-arm64` |
| Windows/Linux ARM | Exact packaged pilot unavailable; do not install the wrong architecture. |

After adding the matching marketplace, type:

```text
/plugin install branchmint@codesmith
```

Use the plugin reload/reopen prompt if your host asks. **Do not add the default source branch as a native marketplace**: it lacks the compiled executable. The platform refs contain reviewed native package content. The Git installs are unsigned alpha packages, not curated directory listings. See [installation and troubleshooting](docs/PILOT-INSTALL.md) for host-specific instructions; [verification](docs/RELEASE-READINESS.md) for exact evidence.

Codex packaged plugin and Claude Desktop MCPB have separate host-specific support; the Alpha.4 package's native MCP and portal have passed extracted SDK testing, but actual interactive Alpha.4 desktop installation and logo/skill picker are not yet verified. See the [host matrix](docs/DISTRIBUTION.md).

## First run: no guessing

1. Open a coding session in a trusted local Git repository and say **"Open BranchMint"**.
2. Click the returned local dashboard link, or use the browser tab BranchMint opens for you. Review the selected repository and exact branch. If multiple scopes match, choose the right one.
3. Choose manual checking or opt in to automatic checks. Public npm lookup permission is off until you explicitly authorize eligible package names. Newly unapproved names are skipped.
4. Click **Check updates**. Review the report, select the exact packages and versions you want, and keep the rest unchanged.
5. Prepare and validate only selected updates. Review the changes and apply locally only after you confirm. A failed, incomplete, dirty or stale report must not authorize an upgrade.

The dashboard runs on your own computer. Its loopback URL is not a phone/LAN link; never share a session token.

<p align="center"><img src="docs/assets/setup-review.png" width="75%" alt="Example setup review with checking preferences and local confirmation"></p>

## What you can do

| Workflow | Purpose |
|---|---|
| Project setup | Bind the exact repository/branch, checking interval and permitted public package names |
| Reports | Compare declared, locked, wanted, latest and recommended versions, including unknown or incomplete results |
| Approved npm updates | Select specific versions; prepare in a disposable snapshot and validate project checks |
| Compatibility review | Optional scoped AI proposal if an approved update breaks compatibility; review and revalidate before apply |
| Check history | Up to 200 recent attempts per exact project/branch, including outcomes and historical reports |
| Scheduled checks | Manual or 1/3/6/12/24/168-hour intervals; optional local worker; missed intervals catch up once |
| Notification settings | Optional authorized recipients, events, developer alerts and manager digests; real provider acceptance not yet certified |

<p align="center"><img src="docs/assets/workflow.gif" alt="Illustrated BranchMint workflow: select, scan, approve, validate, review, and apply" width="100%"></p>

## Ecosystem limits

- **npm:** eligible direct dependencies, devDependencies and supported optional dependencies; lockfile-based reports and explicitly approved updates where supported by the engine. Unverified/private/custom origins are not treated as public.
- **pnpm v9:** report-only for supported committed lockfile data. Public origin may be unknown for integrity-only entries; those require explicit name authorization and are labeled when unchecked. No pnpm upgrades.
- Other package managers and ecosystems are not supported by this alpha. A report can be incomplete, unknown or unsupported. "Unchecked" does not mean current or safe.

See [report fields and the full user guide](docs/USER-GUIDE.md).

## Chat commands

Natural-language examples: **"BranchMint help"**, **"Fresh scan"**, **"Last report"**, **"Check history"**, **"Review selected updates"**, **"Open notifications"**. Skill instructions support English, Gujarati and Roman Gujarati; assistant behavior depends on the host. These are not promised native slash commands. The host may expose the nine skills through its picker or namespace.

| Skill | Action |
|---|---|
| branchmint | General workflows |
| branchmint-help | Show command list |
| branchmint-dashboard | Open local dashboard |
| branchmint-setup | Configure the exact scope |
| branchmint-scan | Fresh check |
| branchmint-report | Latest cached report, no new scan |
| branchmint-history | Recent checks |
| branchmint-plan | Draft exact selected updates |
| branchmint-notifications | Open local notification settings |

## Privacy and safety

Local state, source and history stay on your machine by default. No BranchMint-operated cloud backend, mandatory telemetry, or model API. Optional public npm lookups send authorized package names; authorized prep/downloads and trusted project scripts may use the network; authorized notification providers receive the relevant payload; a hosted AI assistant receives requested scoped tool results/code per its own policies. Credentials belong in your OS credential vault and the local Notifications settings, **not chat or source files**. Project scripts execute in a disposable snapshot, not a hardened security sandbox. Only authorize trusted code and exact recipient destinations.

See [user guide](docs/USER-GUIDE.md), [architecture](docs/ARCHITECTURE.md), and [security policy](SECURITY.md).

## Screenshots

Actual BranchMint interface captured in demonstration mode or disposable local repositories. These are illustrative screenshots, not claims of live provider delivery or current package versions. Synthetic project/recipient data; no real notifications.

<details>
<summary>Dashboard, setup, approval and history</summary>
<p><img src="docs/assets/dashboard-light.png" width="100%" alt="Light dashboard example"></p>
<p><img src="docs/assets/dashboard-dark.png" width="100%" alt="Dark dashboard example"></p>
<p><img src="docs/assets/setup-repository.png" width="100%" alt="Repository setup"></p>
<p><img src="docs/assets/setup-preferences.png" width="100%" alt="Preferences"></p>
<p><img src="docs/assets/approval.png" width="100%" alt="Exact version approval"></p>
<p><img src="docs/assets/prepare.png" width="100%" alt="Preparation review"></p>
<p><img src="docs/assets/validation.png" width="100%" alt="Validation result"></p>
<p><img src="docs/assets/applied.png" width="100%" alt="Example completed local apply"></p>
<p><img src="docs/assets/check-history.png" width="100%" alt="Check history"></p>
<p><img src="docs/assets/historical-report.png" width="100%" alt="Historical report"></p>
</details>

<details>
<summary>Notification and background-check settings</summary>
<p><img src="docs/assets/project-notifications.png" width="100%" alt="Project notification settings"></p>
<p><img src="docs/assets/global-notifications.png" width="100%" alt="Global notification preferences"></p>
<p><img src="docs/assets/background-checker.png" width="100%" alt="Background worker settings"></p>
</details>

## Support, updates and development

- [Full user guide](docs/USER-GUIDE.md) | [Install, update and uninstall](docs/PILOT-INSTALL.md) | [Host compatibility](docs/DISTRIBUTION.md)
- [Source build and CLI](docs/SOURCE-ALPHA-GUIDE.md) | [Architecture](docs/ARCHITECTURE.md) | [Verification scope](docs/RELEASE-READINESS.md)
- For ordinary bugs, open a GitHub issue with platform, version, redacted error and a minimal synthetic reproduction. Never post credentials, private source or sensitive reports. For vulnerabilities, see [security policy](SECURITY.md) before sharing details.
- Plugin upgrade notifications and signed release updates are **not implemented**. Upgrade deliberately through the host after reviewing the next verified matching package. Check the displayed version. No automatic executable replacement.
- Developers: build with Git, Rust/Cargo and platform linker; Node/npm for the React development build and trusted npm project validation. Run `npm ci --ignore-scripts`, `npm run sanity`, `node native/check.mjs --release`. See [source guide](docs/SOURCE-ALPHA-GUIDE.md) for commands and limitations.

Original BranchMint source is licensed under [MIT](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES.md); the exact all-target Cargo.lock archives were checksum-verified and their license texts included, apart from one unsupported UEFI-only crate; the notice inventory is not a legal certification. Release readiness and platform support are intentionally limited.

Made by **CodeSmith**.
