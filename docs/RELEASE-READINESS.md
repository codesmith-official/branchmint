# Private pilot release readiness (2026-12-24)

This is a private alpha, not a public or production-certified release. Historical build/package verification covers Windows x64, Ubuntu x64, macOS Intel and Apple Silicon. Interactive OS acceptance and release signing remain unverified.

| Gate | Observed result |
|---|---|
| Claude Code 2.1.322, GitHub marketplace add + plugin install | PASS registration in isolated clean config. Source binary absent; dev workspace dependency installation refused by host, so source alone is not an operational deployment. |
| Claude Code direct combined GitHub marketplace install | PASS registration in a second isolated config; same source-only limitation. |
| Windows x64 bundled local marketplace | PASS actual host install, configuration, plugin listing and MCP health Connected. No dependency installation warning; no compiler or Node runtime needed by native scanner/MCP. |
| Windows x64 bundled portal, native executable, SHA-256, API and stdio | PASS actual package integration. Selected branch, history, 12 scoped tools and rejection of outside repositories. |
| Native Claude Desktop MCPB | PASS official MCPB 0.3 manifest schema, ZIP integrity/checksum, resolved manifest command, same default local state and official SDK calls. Actual Desktop UI installation is not yet tested. |
| Claude Code clean uninstall | PASS installed plugin removed from disposable config; package remained intact. |
| Codex actual host | PASS packaged Windows alpha.3 native install and actual chat dashboard launch. Official app-server skill list returns nine enabled skills. Visual slash/dollar picker availability in the desktop UI is not verified. |
| Ubuntu x64 and macOS ARM64 | PASS native CI sanity, release build, extracted portal/launcher and Desktop MCP command smoke. Intel macOS package verification passed for alpha.1; Windows ARM64 and Linux ARM64 not yet built or tested. Actual interactive client installs and OS startup service tests remain pending. |
| Actual notification delivery | Synthetic adapter, recipient and authorization tests pass. Owner-observed test returned a durable non-send receipt; provider acceptance, inbox delivery and unattended service operation remain unverified. |
| Release signing and GitHub hosted binary distribution | Pending. No public publish, license decision or directory listing. |

## Reproduction (trusted development checkout)

Build and verify the native release and portal using the existing approved toolchain. Obtain a trusted release binary and its SHA-256 from that build, then run:

```bash
node scripts/package-release.mjs ARTIFACT_DIR dist/BranchMint-Windows-x64-pilot --platform windows-x64
node native/pilot-smoke.mjs dist/BranchMint-Windows-x64-pilot
python scripts/package-desktop.py dist/BranchMint-Windows-x64-pilot dist/BranchMint-Windows-x64-pilot.mcpb
```

A single-platform bundle is explicitly a pilot. Omitting --platform requires all six separately verified binaries, without substituting fake or cross-architecture artifacts. The official MCPB schema is available at https://github.com/modelcontextprotocol/mcpb/blob/main/schemas/mcpb-manifest-v0.3.schema.json. Validate the generated root manifest against it; the SDK test can take an extracted MCPB directory as its second argument.

See [pilot install](PILOT-INSTALL.md), [distribution](DISTRIBUTION.md) and [verification](VERIFICATION.md). Do not treat a successful source marketplace registration as a functioning binary install.

## Cross-platform candidate CI and packaged smoke

The candidate workflow builds and exercises the exact matching native executable on Windows x64, Linux x64, macOS Intel and Apple Silicon, then can assemble the universal Claude marketplace artifact from the same verified run attempt. It checks extracted portal, launcher integrity and version, exact branch, history, read-only MCP scope, legal files, native platform identity and desktop bundle command.

Private Alpha.5 Windows and Linux QA evidence is historical and must not be treated as an Alpha.6 release. The distinct sanitized public source candidate must pass new matching four-platform CI and real installed-host acceptance. Download only reviewed artifacts from an independently verified matching [CI run](https://github.com/codesmith-official/branchmint/actions/workflows/ci.yml); no old development artifact URLs are valid candidate installation instructions. Standard hosted public runner computation is free; artifact quotas and retention still matter. A successful runner job is not publisher signing, production security certification, interactive host acceptance or actual provider delivery. The public default marketplace remains unchanged until a separate verified promotion.

To reproduce on a trusted native checkout with the approved toolchain and Python 3.12+:

    npm run sanity
    node native/check.mjs --release
    python scripts/build-pilot.py

The script refuses existing staging directories, tests the extracted archives and writes uploadable outputs to dist/ci-pilot. No service registration, public release, credentials or real notifications are involved.


## Public-readiness audit, 2026-12-24

| Gate | State / required evidence |
|---|---|
| Public repository contents | Limited historical text scan over 35 local revisions found no common GitHub/npm/AWS/Slack/GCP/PEM token patterns, private-key/dotenv/database file extensions or known personal test identifiers. Current 15 tracked PNG screenshots were visually reviewed; synthetic fixture data and redacted paths were observed. Not exhaustive: run independent credential scanner on all reachable refs and inspect remaining binary assets, releases and branches before publication. |
| SMTP diagnostics | Working-tree change preserves signed old receipts, adds safe failure categories and visible in-modal outcome, along with current-generation attempt readback. It does not send a real mail or establish an authenticated connection. Retest actual SMTP and inbox only with explicit approval; never store raw provider messages or credentials. |
| Registry | pnpm v9 integrity-only provenance is not a verified public origin. Explicitly authorize package names/scopes at project setup; existing consent persists for future checks. Full pnpm upgrades are not supported. Reports label incomplete and do not trigger update notifications when incomplete. Other private registries and package managers remain out of scope. |
| Install and commands | Source-only GitHub marketplace install still lacks native runtime. Package manifest, signed binary distribution, verified upgrade/rollback/uninstall and actual interactive hosts/platforms must be checked; no install script may bypass host approvals. |
| Release update alerts | Development-only opt-in manual and separately opted-in daily/weekly local worker check for fixed HTTPS public GitHub release metadata, signed local cache, bounded catch-up/backoff and deduplicated unread local notice. No actual external check, background service start or signed release verification in fixture tests. External version messages, signing key custody and verified upgrade/rollback remain pending. |
| Scheduler and notifications | Existing worker and 11 adapters are development tested. Actual platform credential vault and OS service behavior, missed-check recovery and real delivery need platform/provider acceptance. No new worker service or sends were authorized by this audit. |
| License / attribution | Owner selected MIT for BranchMint original code on 2026-12-24; dependency/font/image/media attribution review is still required. A public repository is not automatically open source. Reconcile all distributed files, exact asset provenance and transitive license obligations. |
| Public release | BLOCKED until the above checks, review of security disclosure policy and a release candidate matrix with exact artifact hashes have passed. Do not change repository visibility or sign/publish releases implicitly. |

Development changes are not installed into the owner's active Codex plugin merely by editing this branch.

### Additional limited attribution and asset evidence

Offline npm lock inventory: 163 third-party package declarations (134 MIT, 12 MPL-2.0, 9 ISC, 3 Apache-2.0, 3 BSD-3-Clause, 1 BSD-2-Clause, 1 MIT-0); none omitted license metadata. Windows GNU Cargo metadata: 167 third-party packages, all declared licenses. Full all-platform offline Cargo metadata was blocked by an uncached target dependency; it needs actual release-target verification. These counts are not a compliance determination or complete notice bundle.

No unusual EXIF/metadata in 15 current PNGs; animation GIF carries ordinary animation metadata only; SVG and rendering source use generic/synthetic data. Prior binary assets/history still require review.

Setup edit now re-inspects the saved branch, shows how many candidate names lack consent, and exposes exact portal version. Release packaging includes reviewed license and notice files when present and checks that the actual native executable version matches the manifest. MIT source license was selected by the owner and included in the candidate. Third-party notice/license obligations and public release approval remain separate.

Working alpha.4 inventory: 330 declared package entries, 202 distinct locally available license/notice texts, 38 npm target-specific optional package entries without local texts. Local Cargo Windows GNU inventory has text for each entry. This inventory is included in Windows candidate and MCPB packaging; other platform artifact obligations still require review.

MCPB packaging now includes the same allowlisted compiled portal assets as the native plugin, preventing the exposed dashboard command from missing its required frontend. The packaging smoke runs the extracted Desktop binary against those bundled assets; actual interactive installation remains pending. The 38 unavailable npm texts are optional target-specific development packages, not inferred shipped Windows runtime components.


## Alpha.4 user journey acceptance checklist

| User journey | Evidence / disposition |
|---|---|
| Installed plugin opens a local dashboard | Previous alpha.3 actual Windows Codex chat link passed. Alpha.4 packaged native runtime and portal require candidate smoke; actual host installation/restart and picker visualization require attended user acceptance. Source Git marketplace still requires verified native artifact, not a source-only install. |
| Exact current repository / branch | Existing SDK fixture checks workspace isolation, nested paths, detached checkout rejection and exact draft. Alpha.4 pure frontend tests match only valid exact workspace+branch, reject unregistered/detached and surface multiple registered matches; portal opens existing profile instead of automatically adding duplicate. |
| Setup in chat and local consent | SDK fixture verifies draft and exact local confirmation, fresh local scope and no automatic approval. Chat skill routes first-use to local wizard (manual/public-off, 24h suggested optional automatic schedule), saved permissions and notifications separate. Real human easy-setup flow still needs attended UX acceptance. |
| Dependency report | Existing native tests verify npm ranges, pnpm v9 selected committed lock and consent, unknown/incomplete and dirty/stale gates. Alpha.4 frontend tests confirm unknown candidates cannot inflate verified update counts, ignored excluded, other version updates included. UI distinguishes locked/wanted/latest/recommended and reason text, unchecked, read-only pnpm. Actual live private dependency names require user's explicit permission separately. No data invented. |
| History | Native SDK/extracted portal smoke exercises exact branch and stored history. UI marks historical reports read-only and displays actual status/reasons rather than treating unknown as current. |
| Notifications/setup and test mail | Alpha.4 SMTP feedback shows Sending/accepted/failure/uncertain, redacted reason and current-generation signed previous test result, no implicit retry. Mock tests cover signed old receipts plus new failure categories and dedup. Real SMTP/inbox result and actual email templates require user review. |
| Scheduler and service | Native and JS mock tests exercise catch-up, dirty/incomplete suppression, policy and worker gates, all OS service plans. Actual startup task/service on real supported OSs requires approval and verification. |
| Chat help and commands | Nine skills explicitly documented, with English/Gujarati/Roman Gujarati natural-language routing and native SDK tools fail-closed. Prior official standalone Codex skill listing enabled 9/9, picker rendering not observed. A real host agent following each prompt in all languages remains acceptance work; SDK test is not proof of model behavior. |
| Plugin update notification | Development-only manual or separately opted-in daily/weekly worker check, signed result/permission, bounded catch-up/backoff and persistent unread, deduplicated local newer-version notice. It cannot verify a release signature, start a service or install anything. Trusted release signing, external alerts, actual host update/rollback and live release metadata acceptance remain pending. |
| Cross-platform / legal / publish | Alpha.4 candidate remains private and uninstalled. Exact-commit OS CI, other target archive notices/attribution, signed distribution, clean OS install and reviewed public release gate still pending. |

Local alpha.4 tests: 46 native unit/integration tests passed (three live registry tests intentionally ignored), 52 legacy JS fixtures passed, two additional frontend model tests passed, package fixture passed, TypeScript/Vite builds passed. These results do not establish visual browser or real email-provider acceptance. See SECURITY-RELEASE-DRAFT.md for disclosure and attribution gates.

Alpha.4 branding: the original mint mark is now supplied as a contained SVG for Codex logo/composer icon and a PNG for MCPB icon metadata. The installed alpha.3 lacked these manifest fields. Package smoke checks extracted icon paths and byte identity; actual visual display requires host update/restart and user acceptance.
