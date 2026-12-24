# Installation, update, uninstall and troubleshooting

## Claude Code: direct Git marketplace install

Use a current supported Claude Code host on a machine with Git. Select your architecture first. The commands below register the platform-native package rather than the source-only default branch.

| Platform | Marketplace add |
|---|---|
| Windows x64 | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-windows-x64` |
| Ubuntu Linux x64 | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-linux-x64` |
| Intel Mac x64 | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-macos-x64` |
| Apple Silicon Mac ARM64 | `/plugin marketplace add codesmith-official/branchmint#pilot/alpha4-macos-arm64` |

Then type `/plugin install branchmint@codesmith` inside Claude Code and reload if prompted. On supported recent Claude Code releases, the combined command is also available: `/plugin install branchmint --marketplace codesmith-official/branchmint#pilot/alpha4-linux-x64` (Linux x64 example). These are native host commands, not a separate terminal configuration process. The host may ask you to approve installation; do not bypass it.

Each platform branch contains the native executable, local React portal, manifest and nine skills. No Rust/Cargo or Node runtime needed for ordinary scans. Your own Git/npm project operations still use their tools. Windows x64 imports system DLLs and VCRUNTIME140/UCRT; a clean Windows machine lacking the official Microsoft Visual C++ runtime will need the approved OS prerequisite. Ubuntu x64 imports system OpenSSL 3 (libssl.so.3/libcrypto.so.3), libc/libgcc and ELF loader; highest GLIBC symbol version marker is 2.39, so older distributions may not run this binary. Intel macOS and Apple Silicon load normal OS Security/CoreFoundation/iconv/libSystem libraries. These are externally installed OS libraries, not bundled by BranchMint. Do not silently install dependencies. These are unsigned alpha packages; see the [verification matrix](RELEASE-READINESS.md) and [host limits](DISTRIBUTION.md). Source-only main has no binary. Apple Silicon is now available as a separately verified ARM64 package. Linux ARM and Windows ARM packages are not available for this candidate.

Open a trusted repository coding session and ask "Open BranchMint." Use the opened local browser or returned loopback link. Review the exact scope and permissions before any scan. No setup email or package installation occurs implicitly.

## Other hosts

**Codex:** platform-specific packages carry a native Codex marketplace/plugin manifest, logo and MCP executable path. Existing Windows Alpha.3 actual chat/dashboard launch and Alpha.4 extracted SDK smoke passed; the actual Alpha.4 plugin install and visual picker/logo need attended verification. Use only the host's supported marketplace controls; a source-only Git checkout cannot run the native server. Do not paste arbitrary MCP terminal configuration or grant broad filesystem permissions to work around a missing plugin.

**Claude Desktop Chat:** an unsigned native MCPB candidate was schema-validated and exercised via the official SDK on supported packaged runners. Interactive Desktop installation is not verified and no MCPB release download is advertised here. Do not assume a Claude Code marketplace plugin is the same as a Desktop Chat extension.

**Other local MCP clients:** compatibility varies. Use an explicitly reviewed stdio configuration and the correct native binary, authorized workspace and project. See [source CLI guide](SOURCE-ALPHA-GUIDE.md). Ordinary browser or mobile chat cannot access local files automatically.

## Updating or uninstalling

There is no automatic BranchMint release-update alert or signature-verified auto-updater. Versioned marketplace refs represent a selected platform candidate. Source pushes do not update a prior installation. When a newer verified matching package is released, review its release notes and use the host's standard plugin/marketplace update or installation controls, switching to the new approved versioned ref if necessary. Do not auto-replace executables or migrate state without review; check displayed version and reopen only if the host asks.

For Claude Code, use the normal `/plugin uninstall branchmint@codesmith` or plugin manager uninstall flow. Remove its marketplace entry only if no other installed plugin needs it. Uninstalling a host plugin does not necessarily remove local project state, credentials, history or the background worker. Before removing the native app, turn off scheduled checks and use the local dashboard's explicit approved worker removal and notification revocation controls, if previously enabled. Review backups and your OS credential vault separately; never blindly delete project repositories. See the official [Claude Code plugin docs](https://code.claude.com/docs/en/plugins/install) for current host syntax and managed account limitations.

## Troubleshooting

| Symptom | What to do |
|---|---|
| Marketplace inaccessible | Verify repository access and network/Git authentication; the host may be organization managed. Do not expose tokens in source or chat. |
| Marketplace added but no native MCP | Ensure the platform ref, not source-only main, was selected. Confirm required system libraries are present. Confirm the OS/architecture and installed version; reload per host. A missing binary is not a request to install a compiler. |
| Skill list or picker not visible | Confirm BranchMint is enabled. Reload per host, then type "BranchMint help". Natural language and visible picker entries depend on the host. |
| Local link inaccessible | Open on the same machine that runs the plugin. Use the browser tab BranchMint opened and keep the token private; phone/LAN access is not implemented. |
| No project or several branches | Open the trusted repo coding session; review exact project/branch in the portal. No automatic branch checkout. |
| Update count zero but unchecked rows | Unchecked may be unknown, offline, private or unsupported. Review reasons and explicit lookup consent; don't treat as current. |
| pnpm reports cannot upgrade | pnpm v9 support is report-only. Do not use npm to replace the lockfile. |
| Test Mail fails or times out | Review safe error category and connection generation, correct credential/TLS settings locally, check provider/inbox. Unknown outcome must not be retried automatically. |
| Scheduled checks don't run | Verify the machine is awake, worker registration and schedule enabled. Actual OS service acceptance and provider behavior are not certified. |

For unresolved ordinary bugs, submit a minimal synthetic reproduction and redacted errors. Never publish private repo paths, tokens, customer source or report data. See [security guidance](SECURITY-RELEASE-DRAFT.md).
