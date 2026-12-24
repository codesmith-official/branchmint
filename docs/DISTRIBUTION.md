# Host and distribution compatibility

BranchMint's source code, local engine and host integrations are separate. The default source branch is for developers; it has no prebuilt native executable. Versioned platform pilot branches are direct native packages for the indicated host/architecture. Do not install the default Git branch as a runtime package.

| Platform / host | Alpha.4 evidence | Limits |
|---|---|---|
| Windows x64 native package | Extracted CI package, portal/SDK smoke, isolated Claude Code 2.1.322 marketplace add/install | Actual user-facing Alpha.4 Codex/Claude Desktop acceptance pending |
| Ubuntu Linux x64 native package | Extracted CI package/SDK smoke; authenticated Git marketplace registration | Actual interactive local Linux host acceptance pending |
| Intel macOS x64 native package | Extracted CI package/SDK smoke | Actual interactive local macOS host acceptance pending |
| Apple Silicon ARM64 native package | Exact Alpha.4 standard M1 runner [CI package](https://github.com/codesmith-official/branchmint/actions/runs/51542771023), extracted portal/native SDK and Desktop MCPB smoke passed | Actual interactive Apple Silicon host acceptance pending |
| Windows/Linux ARM64 | Not built/tested for Alpha.4 | Unsupported |
| Claude Code marketplace | Native Git platform-specific package, no manual MCP config | Only stated platform refs; not curated directory |
| Codex | Alpha.3 actual Windows host and nine discovered skills; Alpha.4 package manifest/native SDK/logo assets | Actual Alpha.4 desktop install, picker and logo rendering pending |
| Claude Desktop Chat | Unsigned MCPB manifest/schema and extracted SDK smoke | Actual Desktop extension UI acceptance and distribution pending |
| Web/mobile/cloud chat | No automatic access to local engine | Remote transport not implemented |

See [install](PILOT-INSTALL.md) and [verification](RELEASE-READINESS.md).

## Update design (not implemented)

The intended release update mechanism is an opt-in bounded check of fixed-origin authenticated metadata containing version, channel, platform, SHA-256, release notes and verified signature. No repository/package names, machine identifier or credential values are needed for a release check. A future update alert would show the installed/available versions and direct the user to the host's supported install UI, never overwrite executables implicitly. Signing, key custody, verified upgrade/rollback and notification behavior remain release gates. Do not infer that Git source pushes or a dashboard check update the installed plugin.

## Software and privacy boundaries

This alpha is local-first and human-approved. No provider, runtime, service or recipient is enabled automatically. Use trusted project scripts only. Real provider delivery and OS startup service behavior on all platforms remain pending. Browser-only users cannot silently grant local filesystem access. Read [user guide](USER-GUIDE.md) and [security disclosure guidance](SECURITY-RELEASE-DRAFT.md).

References: [Claude Code plugin installation](https://code.claude.com/docs/en/plugins/install), [MCPB schema](https://github.com/modelcontextprotocol/mcpb/blob/main/schemas/mcpb-manifest-v0.3.schema.json), [Codex plugin packaging](https://developers.openai.com/plugins/build/plugins).
