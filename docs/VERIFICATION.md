# Verification

> Historical verification ledger. Capability statements below record the tested release at each milestone. See the current README and user guide for the public Alpha.9 scope and explicitly marked unreleased work.

Linux cloud environment: Node 24.24.0, npm 11.21.3, Git 2.56.1.
- 7 deterministic tests passed: branch vs dirty main, working tree, partial lookup, stale/tampered approval, unsupported rows, CLI non-TTY refusal, MCP SDK stdio client.
- 1 real integration test passed: actual public npm metadata, lock resolution of is-number 6.0.0 to 7.0.0; unapproved is-buffer stayed 2.0.5. Baseline and updated npm ci with scripts disabled plus existing test passed. Apply changed only package.json and package-lock.json in clean feature worktree. Zero source edits; dirty main unchanged, no commit or push.
- Deliberate incompatible fixture: baseline passes; post-upgrade test fails; compatibility_review_required and apply blocked. No source edits.
- First integration iterations revealed duplicate npm config and TLS trust propagation bugs; fixed without disabling TLS. Added bounded registry retries.
- CI template not run on GitHub. macOS, real host installation, UI, notification and AI repair remain unverified/unimplemented. No user repositories or credentials used.

- Windows 10: Node 24.23.0 and npm 11.21.3. Seven deterministic tests and the live npm fixture passed. Fixed Windows CRLF working-tree conversion using exact byte equality after CRLF normalization; preserves output EOL style, still checks commit, exact content and reviewed artifact hashes.

## Phase 02A (Windows)

- Eleven deterministic tests passed: the seven foundation tests plus incomplete registry metadata, malformed/oversized dependency declarations, state redirection/content mismatch, and invalid rehashed plans/signed receipts.

## Phase 02B

- Strict no-emit compiler gate and compile-only negative type assertions for runtime contracts, shared pagination and state-store operations.
- Regression coverage now includes malformed rehashed/signed artifacts, incomplete validation and non-JSON hashes. The pre-push gate reruns all deterministic and live npm fixture checks before transmission.

## Phase 02C

- Two focused Windows interruption tests passed: child exits after the manifest rename, original lock remains; confirmed recovery restores exact bytes and clean Git status. Unrelated manifest edits, corrupted backups, missing interactive approval and repeated recovery are rejected.
- The live public npm fixture includes a check that successful application cannot be recovered as an interrupted transaction.

## Phase 02D

- Four focused regression tests passed: public lookup withheld for private/mixed/unknown origins and unauthorized scopes; custom `.npmrc` caused zero calls, lookalike URLs and weak integrity rejected; optional plan accepted only for a unique direct declaration; missing current release is incomplete.
- Live optional npm fixture passed: is-number 6.0.0 to 7.0.0 under optionalDependencies, is-buffer 2.0.5 unchanged, baseline/updated checks and exact manifest/lock application passed.

## Phase 02E

- Multi-project registry/global notification defaults targeted tests passed; project profile change blocks stale approval, global settings copy remains independent, and removing a project leaves its repo untouched.
- Actual MCP SDK stdio test verifies two authorized repo profiles, default/allowlisted branches, rejection of unlisted projects and cross-project report/plan access, no notification recipients exposed. Legacy single-repo tool test also passed.

## Notification engine 5A

- Targeted regression fixtures verified changed/latest availability deduplication, reappearing updates, linked-worktree dirtiness, same availability at new local commit, offline scan suppression and digest grouping; failed-run previews hide raw errors and recipient addresses; all planned channel previews are transport-free and mention-safe.
- The live optional-dependency fixture additionally verifies a local notification event after authenticated successful apply and suppression of the stale availability preview while the selected worktree is dirty.

## Local scheduler 5B-A

- Two deterministic fixtures with injected clock and registry metadata verify default daily, weekly and manual checks; missed intervals catch up once; project-specific exact branches and clean local Git remain intact. Dirty, incomplete, stale and unauthorized checks are blocked or deferred; state tampering, concurrent execution and profile changes fail closed. No real delivery, persistent OS service, or customer project was used.

### 5B-A configuration follow-up

- Hourly and three-hour intervals, exact project-binding guard, invalid choices and the noninteractive setup confirmation rejection are covered by a deterministic fixture. Existing daily and weekly cases remain unchanged; notifications are independently configured.

## 5B-B delivery state foundation

- Four synthetic-transport fixtures verify closed digest windows, explicit confirmation, missing credential references, duplicate prevention, retry-after and bounded retry budget, permanent rejections, unknown and interrupted attempts, concurrent pass lock, dirty/stale suppression, timeout/abort and tamper rejection. No live provider, real recipient or credential used.

## 5B-C1 fixed HTTPS transport and Windows vault

- Synthetic fetch fixtures cover five provider payloads, strict endpoints, redirect refusal, 429, 4xx, 5xx and ambiguous responses, bounded response bodies, destination/credential-reference guards and Windows DPAPI roundtrip, rotation, binding and removal using fabricated secrets in disposable state. No external provider calls or actual credentials used.

## 5B-C2 SMTP and remaining transports

- Synthetic SMTP and additional channel fixtures verify TLS-required ports, public DNS pinning and mixed/private DNS refusal, exact recipient, response classification, Webex bearer authentication, Matrix transaction path and custom-webhook conservative handling. Windows DPAPI roundtrip also covers synthetic SMTP/Matrix JSON. Nodemailer 11.1.0 is pinned, installed with lifecycle scripts disabled. Runtime npm audit reported zero known vulnerabilities at this checkpoint; this is not a comprehensive security audit. Real provider credentials and live message sends remain untested.

## 5D auto-delivery and startup

- Three deterministic fixtures cover independently approved auto-delivery, exact project and connection generation binding, duplicate suppression, incomplete scans, rotation/revocation, tamper rejection and a Windows Task Scheduler plan with mock invocation and real PowerShell parser validation. No native task was registered; no real recipients or connection credentials were used. Cross-platform vault/startup and native-task end-to-end validation remain release gates.

## 5E native cross-platform adapters

- Mock native keyring and service manager fixtures cover generation rotation, integrity, wrong recipient, exact removal, conflict refusal, user-only launchd/systemd plans and explicit confirmation. Optional @napi-rs/keyring 2.1.3 pinned; Linux explicitly requires persistent Secret Service. Actual Linux/macOS startup and credential store operations remain unverified; no service or credential entry created on the development PC.

## Phase 03 compatibility workflow

- Deterministic fixtures cover approved-package path impact, direct source scope, exact hashes, rejection of unrelated/risky/oversized edits, interactive validation/application boundary, synthetic validated transaction, interrupted multi-file recovery and SDK MCP candidate creation without source changes. Live npm integration adds a synthetic source compatibility failure and validates the exact minimal proposed repair with the unchanged tests before applying. No actual customer project or live AI model call used.

## Plugin release availability (2026-12-24, private development)

- Local Settings card defaults to off. A separately confirmed local permission enables an explicit Check for plugin updates action; no network request occurs on status read, permission save, startup, project scan or MCP. The native request is a fixed public GitHub releases endpoint with platform TLS verification, no redirects/proxy, bounded time/body, no credentials, machine identifiers, installed version or monitored project/package names. Release tag/version data is unsigned metadata, never an executable authorization.
- Offline native release fixtures passed: stable/prerelease selection, malformed/oversized data, empty/old listing, explicit opt-in, duplicate notice suppression, offline stale candidate, persisted signed consent after reopening state, tampered permission rejection without transport. Native full suite 48 passes; 3 intentionally ignored live tests. Formatter and Clippy pass.
- Actual authenticated loopback HTTP smoke passed, including disabled check refusal, wrong confirmation refusal, origin/bearer rejection and enable/disable state readback. This fixture does not contact GitHub or invoke browser automation. Root TypeScript and final React production build pass.
- Test discovery now explicitly enumerates only source test files. Bare Node recursive discovery was finding ignored dist/audit checkout clones and running duplicate fixtures. The intended package allowlist and frontend fixture suite independently passed; full scoped JavaScript run recorded separately below.
- Not installed in active Codex, not published, not a signed release updater. No live public release metadata request, real email, scheduler/automatic plugin-version notification, project modification, signing-key creation or external provider integration was performed. A future release process must publish reviewed eligible GitHub release metadata and implement verified signing before claiming trusted update availability.

- Final scoped JavaScript suite: all 55 tests passed, zero failures; actual package allowlist and frontend fixtures passed, with no ignored dist checkout discovery.

## Periodic plugin release availability (2026-12-24, private development)

- Existing local worker tick now checks one independent signed global release schedule only when separately enabled and due. Daily recommended or weekly cadence; off by default, manual permission alone is insufficient. Does not register/start a service, touch a project scope or delivery transport, send messages, or install software. Missed intervals catch up once; interrupted attempts persist a deferred deadline before metadata access; unavailable results have bounded backoff and rate-limit delay, with no duplicate request on every worker tick.
- Newer eligible version creates one persistent local unread notice until explicitly acknowledged. Rechecking the same version does not recreate a dismissed notice. Unavailable or overdue observations remain labeled stale. Dashboard polls local signed state (not GitHub) and guards against an older poll overwriting newer status.
- Backward-compatible old signed manual state test passes; new fields are absent when unset. All five release-specific deterministic fixtures passed, including distinct periodic consent, catch-up/backoff, exact-version acknowledgment, interrupted attempt, master revocation and tamper rejection. Full native offline formatter/Clippy and 51 tests pass (36 unit + 15 integration; 3 intentional live tests skipped).
- Actual authenticated loopback HTTP fixture passed separate periodic approval/cadence, invalid acknowledgment, disabled check and isolated worker-tick without network. Root TypeScript, production Vite build and three relevant frontend/package-fixture tests pass, including the signing-design allowlist. Previous scoped legacy JavaScript suite was 55/55 at the preceding milestone; unchanged legacy JavaScript implementation was not re-run here.
- Publisher trust/key-custody design drafted in SIGNED-RELEASE-DESIGN.md, including pinned key, detached exact-byte signature, replay/expiry/platform checks and host install boundary. No dependency added, actual key created, publisher signature claimed, external release published, live metadata requested, service started, plugin installed/restarted or real email/message sent. Actual worker and UI visual acceptance remain pending.

## Office pilot feedback fixes (private development; not yet published)

- Linux unit status uses bounded systemd properties and reports configured, enabled, running, failed, transition, conflicts, or unavailable manager separately. Start/Restart require matching local registration and explicit confirmation; unit file and loaded identity are rechecked. Actual office failure cause remains unverified.
- Project removal deletes only the exact confirmed registration; it fails closed on stale confirmation, active operations or unresolved journals. No Git changes or credential removal; historical artifacts remain local without granting new registration approval.
- Dirty/incomplete/stale scan states explain eligibility independently, consolidate duplicate warnings, and keep approval/apply guards. New finite status/ring transitions and focus states respect reduced-motion preferences. Synthetic tests only; actual native host visual acceptance remains pending.
- Proposed verified GitHub artifact attestations documented in PROVENANCE-DESIGN.md. No attestation, signing key, real provider send, service change or public build performed.
- Final local gate: 53 native tests passed (38 unit and 15 scanner/MCP integration), 3 intentionally ignored live tests, rustfmt and Clippy passed. Full scoped JavaScript suite passed 56/56. Focused frontend/package tests 4/4. Final production Vite build and TypeScript passed. Native authenticated loopback smoke passed dirty checkout, duplicate warning suppression, no approval, removal bearer/digest/confirmation rejection, unregistered history and unchanged disposable Git files/branch. No Playwright, real service or network operation was invoked.

## Mixed dependency report and unified marketplace (private development)

- Universal Claude package assembler: 10/10 synthetic tests passed twice; isolated native Windows Claude Code 2.1.322 marketplace/bundle fixture connected. Actual release requires same reviewed source artifacts, real macOS universal2 creation and both modern Mac architecture checks, Linux/macOS extraction and installed host acceptance, exact catalog pin and provenance. Public catalog remains unchanged.
- Independent root Node, nested Node and PHP/Composer groups now include group counts, coverage, exact version rows and bounded snapshots. Pure Composer or nested-only registrations work without a fake package.json. Composer and nested Node remain report-only. Local setup reviews exact Packagist names and separate nested npm permission, old profiles default off. Additional lookups stay manual; scheduled/outbound alerts stay root npm only. Private project identifiers are not sent to a public registry.
- Named detection labels: Next.js, React, Vue, Angular, Svelte, Express, Laravel. Generic Node.js/npm and PHP/Composer reports are not additional named frameworks. Actual version comparisons are package-manager based rather than dedicated framework upgrade engines.
- Exact final local native check passed 62 tests (45 unit + 17 scanner/MCP integration), 3 intentional live tests skipped, rustfmt and Clippy warnings denied. Full scoped JavaScript suite 57/57, TypeScript and production Vite build passed. Official native SDK smoke checked group IDs, independent pages, root eligibility and sidecar approval rejection. Authenticated native loopback smoke tested exact Packagist draft candidates, rejected unreviewed names, rootless backend/frontend, pure Composer branch, aggregate history and unchanged disposable Git state. Legacy signed profile roundtrip, private/custom provenance refusal, ancestor .npmrc suppression and malformed Composer names redaction also passed. Tests use synthetic versions, no real registry or provider network, no employer data or installed host changes. Actual live registry quality, external delivery, visual native host acceptance and publication remain separate.


## Yarn, Bun and NuGet reports (private development; not published)

- Six manager families now represented in native report coverage: npm, pnpm v9, Composer, supported Yarn Classic v1/Berry 4/6/8, Bun text lock v1, and direct NuGet tracked lock snapshots. Root npm v2/v3 remains the only current approved upgrade engine. Other Yarn versions, binary bun.lockb, unsupported/private/ambiguous workspaces or custom config, NuGet conditional/import/CPM/MSBuild evaluation and transitive resolution remain explicit limits. NuGet listed public metadata does not establish actual source feed, package signature or compatibility. No unlisted recommendation. Additional ecosystem candidates are manual, report-only with separately reviewed exact-name consent per manager, no automatic delivery or upgrade.
- Per-manager signed permission migration preserves old profile bytes; separate root Yarn/Bun registry labels and backend action/ignore guards. NuGet groups have project path and direct target framework; overall group/history counts, MCP pages and actual local setup are independent. Malformed root/nested report-only Node names/specs redacted, unsupported empty alternate lock/configuration does not claim complete coverage. Local UI/group/history labels respect root coverage.
- Exact final local native suite PASS 73 tests (53 unit +20 integration; 3 intentionally ignored live tests), rustfmt and Clippy warnings denied. Official native SDK smoke passed on active checkout, including seven group IDs/pages and rejection of new manager plans. Authenticated HTTP smoke passed offline Yarn root + Bun child + NuGet project exact consent drafts, wrong-manager names/uppercase NuGet/wildcard rejection, read-only locked values, aggregate history, NuGet-only registration, earlier Composer/Node fixtures and unchanged disposable Git state. No actual registry, employer repo, email/provider transport, service change or host installation.
- Full scoped JavaScript suite 59/59, final TypeScript/Vite and 5 frontend model tests passed; focused frontend/package suite 7/7 and universal assembler 10/10 passed. Previous local optimized Windows packaging smoke passed direct and extracted Desktop native runtime, with source pin transformed to self-contained archive catalog in synthetic fixture; the newer multi-manager runtime will require its own release builds and isolated OS/host acceptance before publication. No public catalog, tag, version or remote refs changed.

### Alpha.11 release qualification plan

The exact canonical public staging push intentionally does not launch duplicate heavy unit builds. A single owner-approved manual `live_fixture=true` and `universal_package=true` run must prove all four native pilots, Linux integration (including exact normal authenticated Berry and dirty local npm version lookup/apply fixtures), and same-attempt universal assembly. The macOS ARM64 unit uses the documented standard free `macos-15` native ARM64 label with actual runner architecture verification. This avoids duplicate runner contention without relaxing proof; capacity is not guaranteed. No attestation or release publication is implicit.
