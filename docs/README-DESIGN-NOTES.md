# README design notes

The product README uses original BranchMint branding, actual portal screenshots and a locally rendered animation. We reviewed public developer-tool repositories as presentation references:

- [Superpowers](https://github.com/obra/superpowers): clear introduction, workflow explanation and host-specific installation sections.
- [GitLens](https://github.com/gitkraken/vscode-gitlens): benefit-focused product sections, concise getting-started instructions and interface-led explanation.
- [Playwright MCP](https://github.com/microsoft/playwright-mcp): explicit installation/configuration options and tool boundaries.

Divyang additionally selected [ArcMD](https://github.com/Ciao1019/ArcMD) for its product-first showcase, restrained introduction, and evidence-backed technical details; [LoongSage](https://github.com/baidu-baige/LoongSage) for its clear architecture presentation; [Claude HUD](https://github.com/jarrodwatts/claude-hud) for concise installation and security guidance; and [GEO SEO](https://github.com/zubair-trabzada/geo-seo-claude) for command and feature tables. The updated BranchMint layout takes inspiration from the presentation, not these projects' identities or source material.

No third-party screenshots, logos, text or implementation were copied. The product UI captures are from BranchMint's own demonstration mode or disposable local Git/npm fixtures, with personal paths masked. Test recipient names are fictitious; no addresses, API credentials, live company repository details or private URLs are included.

## Reproduce documentation media

From the development checkout, build the React portal and native debug binary using the existing approved toolchain. Run:

```bash
node native/portal-smoke.mjs --screenshots --live-browser
python docs/render-workflow.py
python docs/render-showcase.py
```

The optional live browser fixture uses public npm metadata/downloads and a disposable worktree. It does not touch a real project, register startup or send notifications. Screenshot capture uses the installed Windows Chrome executable; reviewing and copying the intended sanitized captures from native/target into docs/assets is deliberate. Pillow is a documentation-only dependency and is not required at runtime. The GIF uses original geometry and local fonts.
