# BranchMint private pilot installation

This package is an alpha for a trusted disposable test repository. It contains compiled Rust and React assets, not a runtime Node workspace. Do not enable real provider delivery or OS startup during the first trial.

## Windows x64 private pilot

1. Extract the complete ZIP into a stable folder. Keep the bin, scripts, and apps directories together.
2. Ensure Git for Windows is installed. The native executable does not need Rust/Cargo or Node to scan or show the portal. Actual npm upgrades and project tests need the project's own Node/npm.
3. From Git Bash in the extracted package, run:

```bash
bash scripts/branchmint-native.sh --version
bash scripts/launch-portal.sh
```

Open the printed local URL only on the same PC; keep its session token private. The launcher validates the bundled binary checksum. This pilot is locally built and checksum-verified, **not a signed public release**.

## Codex local plugin marketplace (alpha.2)

The verified platform-specific ZIP now includes the Codex marketplace and plugin manifest, portable MCP configuration and native runtime. Extract to a stable path, add the extracted package as a local marketplace from Codex's plugin manager, then install BranchMint. The marketplace can also be registered through a chat installation request where the host supports it. No manual MCP settings are required. Use the matching bundled release; a source-only GitHub checkout does not contain compiled binaries.

Ask “Open BranchMint and configure this repo.” The local portal opens automatically and the chat returns its loopback link. Use the default browser tab opened by BranchMint for local authentication and review. The chat link itself cannot authorize portal API calls. Select the repository and exact branch, review and save. Configure the recipient's SMTP credentials in the Notifications screen, not chat. A host workspace recognizes the same locally approved project while the session remains open. If starting in a projectless chat, choose the repository in the portal and then open a repository-scoped coding chat for MCP report requests.

Codex host permissions and plugin-install consent remain intact. Browser confirmation replaces typing terminal confirmation phrases; it does not make automated approvals or real sends permissible. Cross-platform packaging and actual host acceptance remain distinct gates.

## Actual Claude Code local marketplace

For the Alpha.6 candidate use the verified archive matching your OS and CPU. The office Linux x64 archive is `BranchMint-0.1.0-alpha.6-linux-x64.tar.gz` with a matching SHA-256 sidecar only after the new native build passes. Compare the archive digest with the independently reviewed candidate record, extract into a stable local directory, and keep its folder layout. A checksum checks bytes, not publisher identity.

In Claude Code 2.1.275 or newer:

```text
/plugin install branchmint --marketplace /absolute/path/to/extracted/branchmint-candidate
```

Or run `claude plugin install branchmint --marketplace /absolute/path/to/extracted/branchmint-candidate` from its terminal CLI. For older compatible hosts, use two commands:

```text
/plugin marketplace add /absolute/path/to/extracted/branchmint-candidate
/plugin install branchmint@codesmith
```

Adding the marketplace does not install the plugin. The staged native plugin directly starts the correct bundled executable with `host-mcp` and has no Bash executable setting or manual MCP JSON step. Source development checkout is separate and requires build tools. Do not install unverified source or mismatched architecture. Host trust warnings remain meaningful.

Open a fresh Claude Code session in a disposable test Git repository, then try `/branchmint:branchmint-help` or say “Open BranchMint”. Set up the repository and exact branch in the local portal. The model can request reports or draft changes; it cannot give approval, apply, enable startup or send messages.

A default public marketplace command without a pilot ref requires the [verified combined distribution and reviewed public catalog](UNIVERSAL-CLAUDE-MARKETPLACE.md). The existence of this candidate source or a successful ZIP fixture is not evidence that it has been released or installed.

## Claude Desktop Chat (MCP Bundle)

The Windows x64 pilot .mcpb is a separate unsigned native desktop extension. In Claude Desktop, use Settings > Desktop app > Extensions > Manage (or the Extensions settings layout available in your client) and the custom extension installation option, if permitted by your account or organization.

First configure the trusted repository and exact branch in the local portal. In the extension configuration choose that repository and enter its saved BranchMint project ID. This explicit scope is required; the desktop extension does not automatically browse all repositories. Its native binary runs with your local operating-system permissions. Do not install on an untrusted machine or supply secrets in the project settings.

The bundle's manifest was validated against the official MCPB v0.3 schema and its exact command was exercised against an extracted binary using the official MCP SDK and the same default local state as the portal. Actual Claude Desktop UI installation still requires the owner's attended acceptance test.

## Other local MCP clients

Use your client's supported stdio settings. Point directly to the extracted native executable; use an explicit local state path and workspace scope. Example:

```json
{
  "mcpServers": {
    "branchmint": {
      "command": "D:/path/to/extracted/branchmint-pilot/bin/branchmint-windows-x64.exe",
      "args": ["mcp", "--default", "--workspace", "D:/projects/test-repo", "--project", "test-repo"]
    }
  }
}
```

Actual client support and configuration format vary. Browser-only or phone clients cannot access the local engine automatically. No automatic cloud upload or remote bridge is provided.

## First-pilot checklist

- Configure a disposable Git repository and one exact local branch.
- Check updates. Verify actual resolved versions, category and check history.
- Approve one package, ignore another. Run trusted baseline/updated checks and review the diff.
- Apply only if tests pass, then inspect the local Git diff. BranchMint does not auto-commit or push.
- Set the scheduler frequency, preview notification settings; do not configure live credentials until explicitly ready.
- To uninstall the plugin, use the host's normal uninstall command. It does not delete the native local history, project state or the extracted package. Review those separately if you wish to remove them.

## Linux and macOS pilot artifacts

Use the matching architecture from a successful private GitHub Actions CI run (see [release evidence](RELEASE-READINESS.md)). Extract the tar.gz with your system tar so executable modes are preserved; run the same bash launcher commands above. Use bash for Claude Code. The matching unsigned MCPB is a local Desktop pilot only where the host supports the OS and extension type. No interactive install has been verified on these systems yet.
