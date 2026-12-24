# Verification

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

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
