# Alpha.4 verification scope

This is alpha software, not a production or comprehensive security certification. Evidence was obtained on disposable fixtures, a reviewed source snapshot and exact native CI package builds. Public Git distribution branches retain the verified native binaries (hashes below) and compiled runtime assets, with updated public documentation and repository metadata. A staged Git snapshot is not a signed release.

| Gate | Evidence |
|---|---|
| Native engine | 46 passing Rust unit/integration scanner tests; 3 live registry tests intentionally skipped in the local audit |
| Legacy regression tests | 52 deterministic JavaScript fixtures, 2 frontend model tests, 1 package fixture, TypeScript/Vite builds |
| Platform native package runtime | Windows x64, Ubuntu Linux x64, Intel macOS x64 and Apple Silicon ARM64 extracted portal/launcher/SDK smoke passed |
| Apple Silicon | Exact Alpha.4 standard Apple Silicon package [public CI run 51542771023](https://github.com/codesmith-official/branchmint/actions/runs/51542771023), deterministic source checks, native release, extracted portal/native SDK and Desktop MCPB command smoke passed. Actual interactive client acceptance pending. |
| Local host | Claude Code 2.1.322 isolated exact Windows Alpha.4 marketplace add/install passed; Linux authenticated marketplace registration passed. Actual interactive Linux/macOS host runtime acceptance pending |
| Desktop MCPB | Official v0.3 manifest schema/extracted command and SDK checked; interactive Desktop UI unverified |
| Codex | Existing Windows Alpha.3 actual chat opened dashboard, nine enabled skills; Alpha.4 contained original logo and exact executable path, extracted SDK smoke. Actual Alpha.4 logo/picker acceptance pending |
| Scope, approvals, reports | Native fixture checks workspace isolation, exact branch, pnpm v9 report-only, unknown/incomplete and dirty/stale gates, consent and validation; frontend confirms unknown rows don't inflate update count |
| Notifications | Synthetic adapters, safe SMTP outcome, timeout/unknown and signed attempt persistence; actual provider acceptance/inbox, approved email template UX and unattended delivery still pending |
| Background worker | Tested plans, catch-up, dirty/incomplete suppression and worker permission gates; actual OS service acceptance not completed |
| Privacy and release integrity | Targeted secret/private-data pattern screening and screenshot metadata/visual review; independent full scanner, signing and authenticated updates still required; exact locked dependency archive notice inventory reviewed |

## Exact native binary SHA-256

| Platform | SHA-256 |
|---|---|
| Windows x64 | 3934e762dd950cf453597dbc67d747653cbc5f899c0382329a7c96d9b1ba19dc |
| Ubuntu Linux x64 | b93644c43ac7e5bad1870cb9a130948d3f4f251fdcb57b3d8d44d738e68ccd5f |
| Intel macOS x64 | a40b2ed74cd778138d99b51a67b2457dac8d95596d205d8a791117765f01c3a3 |
| Apple Silicon ARM64 | b6f9a13b9c8b1a0c26e6545c86a8cdfae0b12f183733047262f0e593481fd906 |

These checksums detect modification compared to the reviewed package, not publisher signature verification. The matching platform marketplace branch includes a SHA256SUMS file and binary checksum. Do not substitute another architecture or older build. The Apple Silicon exact native archive SHA-256 is `4e17270bb238053df29d5fead0bef77fa61ddea5cc8ecc17426181e19b1a5122`. Its Mach-O import table references normal macOS system libraries; no third-party system library copies are included.

Original code is MIT-licensed. All 268 exact locked public crate archives were independently checksum-verified; 267 provide license/notice texts (484 files before deduplication). The single missing separate text is r-efi on the unsupported UEFI-only target. The conservative all-target supplement includes Windows/Linux/macOS dependencies. npm runtime React/React DOM/Scheduler/Vite notices are present; 38 unavailable optional npm build-target packages are not redistributed in native marketplace packages. External OS libraries are dynamically imported, not bundled. Exact release SBOM, assets/legal review and any future redistribution obligations remain follow-up; this is not a legal certification.

## Reproduce from source

Use a trusted development checkout and approved toolchain. Set up Rust/Cargo and native linker; Node/npm for development build. `npm ci --ignore-scripts`, `npm run sanity`, `node native/check.mjs --release`, then `python scripts/build-pilot.py` into a fresh staging directory. The package script verifies version/checksum, legal/notice files and extracted native SDK smoke. Do not run tests against a production repo or actual credentials. See [source guide](SOURCE-ALPHA-GUIDE.md), [architecture](ARCHITECTURE.md), and [license notices](../THIRD-PARTY-NOTICES.md).
