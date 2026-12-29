# BranchMint 0.1.0-alpha.11

After the verified release is promoted to the public default marketplace, use the following in Claude Code (do not use these for an unpublished staging folder):

```text
/plugin marketplace add codesmith-official/branchmint
/plugin install branchmint@codesmith
```

Or, on Claude Code 2.1.275 and later:

```text
/plugin install branchmint --marketplace codesmith-official/branchmint
```

The bundled MCP server selects the operating system automatically. Supported native targets are Windows x64, Linux x64 and Intel/Apple Silicon macOS. Windows/Linux ARM and other architectures are not supported by this package. No separate language runtime, shell selection, or manual MCP configuration is needed for the native scanner. Git and supported system libraries are still required. See the [project documentation](https://github.com/codesmith-official/branchmint) for exact prerequisites, provenance and tested capabilities. After installing, open a repository-scoped Claude Code session and invoke `/branchmint:branchmint-help` or say "Open BranchMint". Marketplace registration alone never installs a plugin. This staging output alone is not a signed or certified release.
