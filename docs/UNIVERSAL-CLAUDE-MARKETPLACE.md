# One Claude Code marketplace, four native targets (private implementation)

## User experience after the next verified publication

```text
/plugin marketplace add codesmith-official/branchmint
/plugin install branchmint@codesmith
```

Or, in a Claude Code session on v2.1.275+:

```text
/plugin install branchmint --marketplace codesmith-official/branchmint
```

Marketplace registration alone does **not** install a plugin. The install step remains; the host chooses the native OS automatically, rather than the user choosing a `#pilot` ref. Do not tell existing users to reinstall until the combined distribution branch and pinned catalog are actually published and tested. Current platform-specific Alpha.4 branches remain the verified fallback until then.

## Why the embedded MCPB route

Claude Code's regular plugin manifest does not document an OS/architecture selector for a `.mcp.json` command or a marketplace entry. A `command` plugin source is possible, but it executes an already installed tool via `sh` or `cmd.exe`, needs the user's acceptance, can be blocked by managed settings, and may run once a session. A separate Node/Python/Bash dispatcher cannot honestly promise that those runtimes are on a machine with Claude Code's native installation. Claude Code's documented `mcpServers` bundle path and MCPB `platform_overrides` solve OS-level native launch without an install script. Sources:

- [Claude Code plugin manifest reference, mcpServers](https://code.claude.com/docs/en/plugins/manifest-reference#mcpservers)
- [Marketplace reference, plugin sources](https://code.claude.com/docs/en/plugins/marketplace-reference#plugin-sources)
- [MCPB manifest specification](https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md)
- [Apple: building a universal macOS binary](https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary)

The combined plugin has no `.mcp.json` or `userConfig` launcher requirement. `plugin.json` declares `mcpServers: "./branchmint.mcpb"`. The bundle contains one portal build and three standalone native executables:

| Host OS | Executable selected by MCPB | CPU support |
| --- | --- | --- |
| `win32` | `server/branchmint-windows-x64.exe host-mcp` | x86-64 |
| `linux` | `server/branchmint-linux-x64 host-mcp` | x86-64 |
| `darwin` | `server/branchmint-macos-universal2 host-mcp` | x86-64 and ARM64, selected natively by macOS |

MCPB overrides are OS-only, **not CPU selectors**. Linux/Windows ARM64 and other architectures remain unsupported. The packaging generator rejects wrong PE/ELF machine types and invalid or wrong universal2 slices. On an unsupported ARM system, an x64 binary may fail at the loader or run under OS emulation; the manifest cannot itself reject that architecture. Do not claim supported emulation or architecture detection there; add a native OS physical-architecture guard if a friendly preflight is needed. Linux and Windows system library prerequisites remain (see release docs). This is specifically a Claude Code package; Codex's existing direct-native platform packages and desktop bundle generation stay separate and unchanged.

The native executable sits exactly one level below the extraction root, so its existing portal asset path resolves to `apps/portal/dist/` in the same bundle. Executables have explicit Unix mode 0755 in ZIP metadata. The generator verifies mode/hash readback, but actual macOS/Linux host extraction and executable launch still require tests.

## Maintainer-only build and promotion (no user commands)

1. Build, test and attest all four *same reviewed public-source commit* native artifacts through the release process. Build exactly one portal asset set and assemble each platform stage with the existing `package-release.mjs ... --platform ...` from the same version/content. Do not mix private commit IDs into public metadata. The new generator requires the same version, exact portal/skill/legal bytes and matching native launchers/checksums. Inputs are the verified stages, not untrusted user downloads.
2. Produce the universal2 binary **on macOS CI** with Apple's `lipo`, using the exact reviewed thin binaries. Example for the maintainer:

   ```sh
   lipo -create mac-intel/bin/branchmint-macos-x64 mac-arm/bin/branchmint-macos-arm64 -output branchmint-macos-universal2
   lipo -archs branchmint-macos-universal2  # expected x86_64 arm64
   shasum -a 256 branchmint-macos-universal2 | awk '{print $1}' > branchmint-macos-universal2.sha256
   ```

   Run actual native portal/SDK smoke on both architectures. Even if thin slices match, the universal file has a **new** digest and requires independent provenance; never claim the previous thin attestations are an attestation of the fat file. If the publisher later signs/notarizes or otherwise transforms binary bytes, redo the checks for the resulting artifact rather than silently reusing digests.
3. Run the assembler in a fresh local staging output directory (Python is a maintainer build tool only):

   ```sh
   python scripts/package-claude-universal.py assemble \
     --windows-x64 /verified/windows --linux-x64 /verified/linux \
     --macos-x64 /verified/mac-intel --macos-arm64 /verified/mac-arm \
     --macos-universal2 /verified/branchmint-macos-universal2 \
     --source-commit <40-character-reviewed-public-source-sha> \
     --output /existing/staging-parent/combined
   ```

   `--source-commit` is a provenance **label**, not proof; validate it separately against the trusted CI run and attestation. The assembler rejects missing/malformed/mismatching native checksums, architecture headers, stage manifest, launcher, common portal/skill/legal content, wrong/missing/overlapping universal slices, overly large files/bundle, and unknown portal asset names. It never downloads, builds native code, installs, executes inputs or publishes anything. Output includes a local relative-source marketplace for test, the nested plugin, immutable bundle SHA, native SHA listing, supported targets and original notices. No generated data, arbitrary input files, or user secrets are copied. Preserve the reviewed source stage and the generated bytes before promotion. A `.mcpb-cache` directory may appear inside test clones; do not commit it or any test fixture. The generator creates an ignore for this cache.
4. Validate **the actual final package** through a fresh isolated Claude Code installation/host integration on Windows x64, Ubuntu x64, Intel macOS, and Apple Silicon macOS, including bundle extraction, executable permissions, correct native architecture, `host-mcp` initialization and all tools, actual dashboard assets/link, first-time setup, and one update scan in a disposable synthetic repo. Test host/service upgrade/uninstall with a pre-existing Alpha.4 registration and persisted state: the installed binary path changes when the MCPB cache changes, so any configured worker service must point to the correct verified executable and not silently keep running an old artifact. Handle migration through the explicit service settings and confirmation flow; do not remove user's repository, approvals, credentials or data as an incidental packaging operation. Test wrong-OS/unsupported CPU behavior and actual native loader errors. Review the final source and artifact logs for sensitive identifiers, and attest the *exact* final `.mcpb` plus combined native artifacts. GitHub/Sigstore provenance is not the same as publisher or OS code signing, and a checksum is not a safety certificate; retain appropriate trust warnings. No automatic self-update is added.
5. Publish the reviewed staging tree to a dedicated versioned distribution branch (for example `distribution/claude-v0.1.0-alpha.6`) **only after approval**. Commit only the generated `.claude-plugin/marketplace.json` and `plugins/branchmint` tree (not any extraction cache, old binaries or fixture). Keep public source `main` and private development repo unchanged until distribution is ready. With the exact verified distribution branch commit SHA, generate the *public default catalog* **as a separate output**, not inside the distribution branch itself:

   ```sh
   python scripts/package-claude-universal.py catalog \
     --distribution-ref distribution/claude-v0.1.0-alpha.6 \
     --distribution-commit <40-character-verified-distribution-commit-sha> \
     --output /existing/catalog-parent/marketplace.json
   ```

   The catalog uses the documented `git-subdir` source, public canonical URL, fixed `plugins/branchmint` path, explicit ref and exact SHA. This keeps the large archive off source `main`; the host can sparse/partial-clone the distribution subdirectory on supported Git hosts. `sha` pins the payload; it does not by itself attest the artifact. Avoid circular reference: the distribution commit must exist and be verified before writing the default catalog that refers to it. Verify anonymous clone exact branch + SHA and the actual host's remote source fetch/install behavior; validator checks schema only and does not fetch remote source. Once verified and approved, copy only this generated JSON to public `main` `.claude-plugin/marketplace.json`, leave source development manifest and Codex source/install paths intact, and document the simple command above. Bump the version consistently on next update and change the reviewed catalog pointer only after the new artifact is verified. Existing platform-specific pilots and their docs remain available until migration acceptance is complete.

## Verification at this milestone

- Offline synthetic test suite: `python -m unittest discover -s test -p test_package_claude_universal.py -v`. Fixture format headers are intentionally not runnable; they test safety/format predicates, not actual operating-system binaries.
- Real installed Claude Code 2.1.322 on Windows: strict validator passed generated local marketplace, embedded plugin and proposed pinned remote-source catalog shape. A separately compiled tiny std-only native Rust **synthetic MCP** probe (no project access, no external services), embedded as the Windows target in generated staging, returned `Connected` with `claude --plugin-dir <fixture> mcp list` in an isolated config/workspace. Earlier independent probe with nonexistent default launcher confirmed the host applied `win32` override and expanded `${__dirname}` including a path with spaces. No actual plugin was installed or restarted; no actual BranchMint executable run in this fixture. Linux/Mac host acceptance, final universal2, attestation, full cross-platform package smoke, and actual remote fetch/install are still pending. No source/catalog was published or new CI invoked by this private implementation.


### Independent source and distribution catalogs

A new candidate source build may use a valid public default catalog pinned to an earlier published distribution, while its own plugin version is newer. The platform packaging builder validates that source catalog shape, reads its own reviewed plugin/npm manifest version, and always synthesizes a local marketplace with source "./" and that exact version inside the native archive. Existing direct local source catalogs must match their own version; canonical git-subdir pins must use the approved repository, versioned distribution ref, plugin subdirectory and exact SHA. Wrong/malformed/noncanonical pins fail before output. The archive never inherits a remote fetch source. Build-pilot and packaged native smoke assert that invariant. The universal catalog generator remains separate: it creates a pinned public catalog only after the actual distribution ref exists. No published catalog was changed by this regression fix.


### Candidate CI integration (unexecuted until separately authorized)

The existing CI workflow now has an explicit `universal_package` workflow-dispatch option (default false). All four native jobs must pass their own package, native SDK and portal smoke checks in the same exact commit/run/attempt. Each records a SHA-256 receipt binding both archives and both sidecars to source, version, repository, run, attempt and platform. The Apple Silicon assembly job downloads only those immutable same-attempt artifacts with digest mismatch as an error, rechecks every receipt and native stage, uses Apple's `/usr/bin/lipo` to assemble Intel + ARM64, and validates exact slice bytes. It uploads a review-only ZIP plus checksum and receipt for seven days; no Git branch, release or catalog is written. Re-run all jobs if necessary so that mixed run attempts cannot silently supply missing artifacts. Private SHA-256 Git source labels are accepted for local staging only; public catalog pins remain exact 40-character reviewed distribution commits.

A separate explicit `attest_public_universal` option is permitted only with universal assembly on canonical public repository ID 1509762258 main. It re-downloads the exact final artifact and independently checks the archive, embedded bundle and native subject bytes; its scoped GitHub attestation action does not publish a release, change a catalog, sign operating-system binaries, or verify publisher identity. The candidate workflow has not run. Before promotion, review actual CI logs and verified attestation, perform installed-host tests on all four targets, approve distribution commit and verify its exact SHA, then separately approve the public catalog pointer. No automatic publication or update install is permitted.

Maintainers can run offline structural tests with `python -B -m unittest discover -s test -p "test_*universal.py" -v`. Synthetic binary fixtures are never actual platform acceptance.


### Distinct private and public Git histories

The private development checkout uses Git SHA-256 (64-character commit IDs), while the separate canonical public repository uses Git SHA-1 (40-character commit IDs). Both full formats can label isolated review stages; neither identifies a commit in the other repository. Never truncate, hash-convert, rename, or relabel the private commit or its staged artifacts as public. The documented Claude Code pinned remote source uses the verified exact 40-character public distribution commit; no SHA-256 remote pin support is assumed. The public attestation job additionally requires a real SHA-1 checkout of the canonical public main repository, exact 40-character commit, repository ID, and matching same-run artifact receipts; any mismatch stops before attestation.

A maintainer must separately review and approve the exact intended public source tree; preserve a mapping of the full private SHA-256 and separately reviewed full public SHA-1 commit. For each repository, record a sorted, deterministic inventory of the reviewed tracked source paths, Git modes, blob byte lengths and SHA-256 digests of exact blob bytes (read via Git, not normalized checkout files); fingerprint the canonical serialized inventory with SHA-256. Review any intentional public/private source differences, exclude nothing silently, and keep the independently approved public tree fingerprint with the release record. Identical source bytes do not make Git commit IDs or private artifacts interchangeable. Build and test again from the exact approved public source; attest only those new same-public-run bytes. A distinct public distribution commit must contain those exact verified artifact bytes before the default public catalog can pin it. All such review, promotion and hosting decisions remain manual and separate; this CI never copies or pushes private source into public history.
