# Distribution and public release plan

BranchMint is a private development alpha today. The release goal is a single discoverable product with a shared local-first engine and host-specific install packages. Publishing, choosing a public license, changing repository visibility, and marketplace submissions require the owner’s explicit decision.

## Claude distribution tracks

**Current scope: GitHub direct repository installation and adding our GitHub-hosted marketplace only.** Public Claude directory/curated listing submissions are explicitly deferred; do not submit without a new owner decision.

| Surface | Planned install path | Release gate |
| --- | --- | --- |
| Claude Code / CLI / IDE / Desktop local Code session | Public Git repository containing a valid Claude plugin and marketplace manifest; direct Git install on supported versions, or add marketplace then install | Validate and smoke-test the packaged plugin on a clean machine and supported OS; verify pinned release dependencies and permissions |
| Claude Desktop local Chat | Signed desktop MCP extension (`.mcpb` or current supported package) with explicit local project access | Test install/update/uninstall, local Node/runtime packaging and optional credential-vault setup; distribute through the GitHub release only |
| Claude web / mobile / cloud chat | Plugin or remote MCP connector with optional authenticated local runner or approved remote repo integration | No direct local filesystem access from ordinary cloud chat; user-controlled authorization, transport and tenant isolation must be verified before this track |
| Claude public directory | Deferred; not in the current release scope | Separate owner approval required before any submission |

When an authorized user can access the repository, the Claude Code marketplace commands are:

```text
/plugin marketplace add codesmith-official/branchmint
/plugin install branchmint@codesmith
```

On a compatible recent Claude Code release, a direct git install can also work:

```text
/plugin install codesmith-official/branchmint
```

The private source alpha includes the Claude plugin and CodeSmith marketplace manifests (local validator passed), the native-only launcher, and a locked source build fallback. Both GitHub registration routes were verified on Windows Claude Code 2.1.322. The source-only plugin still lacks a native executable; the separate packaged Windows x64 local marketplace install and MCP health passed. An unsigned Windows MCPB manifest and actual server launch passed schema and SDK checks, not Desktop UI installation. No public repository or signed release exists. See [release evidence](RELEASE-READINESS.md) and [pilot install](PILOT-INSTALL.md). The commands above become usable when an authorized user can access the repository and has a verified local binary or approves a local source build.

A developer can paste the accessible repository link and request installation in a coding-capable agent; the README should make the supported installation steps obvious. A normal browser chat cannot silently install local software and must not bypass host approval, organization policy or project-specific permissions.

## Portable release package

- Keep BranchMint engine, CLI, scheduler, approval and local storage independent of Claude, ChatGPT, Cursor, Copilot or any other agent.
- Add host-specific adapters and manifests rather than duplicating business logic. Use the shared local MCP contract where supported; web-only agents require separate authenticated remote transport and a deliberately authorized runner.
- Ship stable release tags, reproducible lockfile builds, checksums/signatures, schema migrations, dependency and secret scanning, tests across supported Windows/macOS/Linux, verified upgrade/rollback/uninstall and clear minimum runtime requirements. The installer must handle its bundled or pinned internal packages automatically; users should not run dependency commands individually. Detect missing Git/Node prerequisites and offer an explicit approved setup path rather than silently installing system software. Validate install on a clean machine from both GitHub routes.
- Provide beginner-friendly setup flow: choose repo + exact branch, optional automatic checks (1/3/6/12/24/168 hours), optional notification preferences; never scan, install background service, or send messages without the relevant consent.
- Include clear license, privacy policy, security/disclosure process, support URL and examples. Never publish credentials, recipient data, private project state or customer repos. Public GitHub release is a reviewed milestone; any future public directory submission is outside the current scope.

References (checked 2026-12-23): [Claude Code install and marketplaces](https://code.claude.com/docs/en/plugins/install), [Claude unified directory](https://support.claude.com/en/articles/14328846-browse-skills-connectors-and-plugins-in-one-directory), [Claude Desktop and extension submission](https://support.claude.com/en/articles/10065433-install-claude-desktop), [Local versus remote connectors](https://support.claude.com/en/articles/11725091-when-to-use-desktop-and-web-connectors).

## Plugin version availability (development: opt-in manual or periodic local check)

The local portal Settings now has a separate BranchMint plugin updates card. It is off by default. Explicitly enable the permission, then click Check for plugin updates to request the fixed public GitHub releases listing over TLS. No monitored repository names, package names, installed version, machine identifier or credentials are sent; GitHub sees ordinary network connection metadata such as the connecting IP. The check reads at most 20 public release records, ignores drafts and incompatible prerelease channels, stores signed local state and deduplicates the newer-version notice. An unavailable or rate-limited check retains any previous candidate as stale information; a missing eligible published release is not an all-clear. No API call happens merely by opening Settings or enabling manual permission. A separate explicit daily/weekly schedule is off by default; if enabled, the already-running local worker checks once when due, catches up once after downtime, and defers errors with bounded backoff (rate-limit waits six hours). Enabling this schedule does not register or start a background service. Check now refreshes the result and next due time; turning off the master permission revokes both modes. A new eligible version creates one persistent unread local dashboard notice; acknowledge it explicitly to dismiss. The portal reads only local signed state every minute to see worker results. An interrupted attempt or unavailable result stays visibly stale, not a fresh update. The listing does not prove a publisher signature, and no binary, asset URL, or release body is trusted or downloaded. No automatic replacement or external notification.

### Future publisher-signed release design (not implemented)

See [signed manifest, trust and key custody design](SIGNED-RELEASE-DESIGN.md). The simpler host manual update path remains the default.

- A versioned local pilot marketplace points to one staged package; pushing source code does not notify or upgrade that installation. Install the next verified package through the host UI, preserving local state. Codex Git marketplace upgrade refreshes the configured Git marketplace snapshot only.
- For distributed builds, publish an authenticated, fixed-origin release manifest containing channel, semantic version, release notes, platform/architecture, SHA-256 and a verifiable release signature. Reuse the separately opted-in local worker schedule, sending no monitored repo data, package names, machine identifier or SMTP secrets. Authenticate publisher bytes with a pinned key before claiming signature-verified availability.
- Show Installed / Available versions in the dashboard and a one-time notification per new release through the explicitly enabled channel; open the supported host installation UI for review instead of automatically replacing a running executable. A Codex install/detail deep link is usable only once the target marketplace already contains a real reviewed package. Avoid private desktop APIs.
- Verify signature/checksum before installation, preserve the state and credential vault, support rollback, and require explicit consent for a restart. The development alpha has no signed release manifest, external version notification or automatic installation; the local unread availability notice is not a publisher-signature claim.

Codex references: [Official plugin packaging](https://developers.openai.com/plugins/build/plugins), [Codex CLI commands](https://learn.chatgpt.com/docs/developer-commands), [Desktop plugin links](https://learn.chatgpt.com/docs/reference/commands#plugin-install).