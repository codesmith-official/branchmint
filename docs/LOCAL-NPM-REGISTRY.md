# Local npm registry upgrades (development candidate)

BranchMint uses the installed npm package manager itself. It does not calculate a replacement dependency tree. The local registry flow is a separate, explicit manual operation for supported mixed/private npm projects. The ordinary public-only scanner remains the default; the local registry option does not change lookup permission, background schedules, notification delivery, or MCP authority.

## What happens

1. Select the exact registered, currently checked-out **clean** Git branch and obtain a fresh committed npm report. In **Use local npm registry configuration**, enter the exact newer stable versions for the direct dependencies to change. A private version may not appear in a public report. Enter a known exact version manually, or select up to 20 direct dependencies and explicitly review and authorize a one-time **Check available versions** operation. The installed npm itself runs `npm view <exact-package-name> versions --json` inside the isolated reviewed local registry context, returning only bounded stable newer versions. Choose a version deliberately; version checking never creates, approves or applies a plan, and never runs on a schedule.
2. Click **Review local npm configuration**. BranchMint reads the local root .npmrc and reviewed npm user configuration, but makes no registry requests. The portal shows the effective HTTPS registry and scope mappings, credential-source names (never values), canonical local Node/npm CLI paths, and an opaque non-secret routing/runtime fingerprint.
3. Explicitly authorize the exact local plan and the separate trusted validation step. This authorizes npm package name/version metadata and archive requests to the reviewed configured registries. Do not authorize an untrusted project, registry or local package-manager installation.
4. BranchMint stages a private temporary project copy and uses the installed npm CLI with exact manifest pins:
   - `npm install --package-lock-only --ignore-scripts --no-audit --no-fund --strict-ssl=true --allow-git=none --allow-remote=none --allow-file=none --allow-directory=none` (in the isolated resolution directory; reviewed npm registry config is used instead of forcing the public registry).
   - `npm ci` with the same safety flags on separate baseline and candidate snapshots. Frozen installs must preserve exact manifest and lock bytes.
   - Existing trusted `test`, `typecheck`, `lint` and `build` scripts, where present, run only after temporary npm credential settings and credential environment variables are removed. A snapshot is **not an operating-system sandbox**. npm and project scripts are trusted local code.
5. Review the exact direct manifest selections and every changed lock record, including additions/removals and transitive version or metadata changes. All unselected direct lock records must stay unchanged. Failed resolution, origin mismatch, invalid artifacts, altered scope or failed checks prevent application.
6. Explicitly apply the exact signed candidate. BranchMint writes only package.json and package-lock.json to the original clean selected local branch. It does not install into the original worktree, commit, push, publish or deploy. The existing signed durable journal supports rollback on write error/interruption; use the saved operation status and explicit recovery rather than retrying an uncertain write.

## Credential and data boundaries

Only reviewed canonical HTTPS default/scoped registry URL (including exact path prefix) and origin-bound npm token authentication are accepted. Ambient proxy or alternate TLS trust overrides are refused. An optional canonical local certificate-only PEM file from NODE_EXTRA_CA_CERTS can be explicitly reviewed by its path and digest; exact verified certificate blocks are staged in a disposable private file and cleared before trusted checks, with no trust-store changes. Both literal and environment-based tokens remain local. Temporary generated npm configuration contains only routing and token placeholders; actual token values are passed solely to the approved npm child process. npm lifecycle scripts, audit, fund and debug logging are disabled during resolver/installs. Raw npm stdout/stderr are not shown, persisted or sent. Trusted project checks receive a clean credential environment. Credential rotation using the same reviewed source and routing is allowed; routing, credential source type/name or the reviewed Node/npm CLI file identity changing requires a new review.

No local registry plan or candidate is returned through MCP or included in outgoing notification events. The signed private local state may contain project manifest and lock snapshots, local package names and reviewed registry URLs without credentials. No credential values or their hashes are part of the signed plan. No registry requests occur on page load, scheduled scans or local review. The npm client is trusted to enforce normal HTTPS/auth scoping; this feature is not a network-isolated execution sandbox, package signature verifier or complete runtime publisher verification.

## Supported now

- A standard npm v3 package-lock.json, exact direct registry dependencies, no competing package-manager lock or workspace configuration.
- A canonical HTTPS default registry and explicit @scope:registry overrides using ordinary npm registry tarball naming and strong locked integrity.
- Root project and reviewed user .npmrc, with registry mapping and scoped :_authToken entries. Common npm-specific environment token names (NPM_TOKEN, NODE_AUTH_TOKEN, NPM_TOKEN_*, GH_TOKEN, GITHUB_TOKEN) or literal token values are supported. An unsupported, missing, insecure or ambiguous setting is refused before resolution.
- An installed supported recent npm 11 (or newer with all required supply-chain flags) and Node, whose canonical executable/npm CLI file digests are reviewed and rechecked.

## Still visible but report-only / blocked

The scanner still shows unsupported rows and the local review reports the specific safe reason instead of silently trying an update. This candidate does **not** support arbitrary private registry authentication schemes, custom npm global configuration, client-cert/key config, arbitrary env substitution, insecure HTTP, credential-bearing URLs, package aliases, links or workspaces, file/git/direct remote URL dependencies, bundled/shrinkwrapped dependencies, override layouts, mismatched registry origins, missing strong integrity, non-conventional registry tarball paths, malformed or ambiguous graphs, or stale/dirty/detached checkouts. Some enterprise registries use special archive URLs or authentication mechanisms that need separate qualification. Do not disable these checks or change your company's registry settings just to make BranchMint pass. If ordinary npm itself works but BranchMint refuses, report the **sanitized reason**, not the actual private registry URL, package names, files or token.

## Other package managers

Public Alpha.9 retains the explicit locally reviewed npm registry lane introduced in Alpha.8. This credential/configuration lane remains npm-only. Public Alpha.9 adds narrow direct public root Linux x64 manager workflows; other scopes and platforms remain report-only. The native qualification uses the actual installed package manager, not a new resolver. The narrow public alternate-manager lanes bind the fixed npm public registry routing independently of the local npm credential lane:

| Manager | Actual guarded command (exact selected targets in temporary project) | Frozen verification | Status |
|---|---|---|---|
| npm | npm install --package-lock-only | npm ci | public Alpha.8 native local registry path |
| pnpm v9 | pnpm update --save-exact --lockfile-only --ignore-scripts --ignore-pnpmfile name@version | pnpm install --frozen-lockfile | Alpha.9 Linux x64 only, exact committed v9 pin (tested 9.15.9) |
| Yarn Classic | yarn upgrade --exact --ignore-scripts --non-interactive --no-default-rc name@version | yarn install --frozen-lockfile | Alpha.9 Linux x64 only, exact 1.22.22 |
| Yarn Berry | yarn up --exact --mode=skip-build name@version | yarn install --immutable --immutable-cache --mode=skip-build | Alpha.10 candidate Linux x64, exact 4.19.0 metadata v10/cacheKey10c0 direct stable unscoped public leaves; public Alpha.9 report-only |
| Bun text lock | bun update --exact --lockfile-only --ignore-scripts name@version | bun install --frozen-lockfile | Alpha.9 Linux x64 only, exact 1.5.0 text lock v2 |
| Composer | composer update exact selected names --no-install --no-plugins --no-scripts | composer install --prefer-dist --no-plugins --no-scripts; validate and check-platform-reqs --lock | native fixture passed; production gate remains disabled |
| NuGet | dotnet restore | dotnet restore --locked-mode | synthetic restore passed; package signature/revocation evidence unresolved, report-only |

Additional ecosystems such as Python (pip/uv/Poetry), Maven/Gradle, Go, Cargo, Ruby and Dart are not implemented adapters today. A future update adapter must use the actual package manager command, the same explicit local trust/registry consent and isolated exact-file validation/approval/recovery boundaries.
