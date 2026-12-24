# Notification engine — local outbox and dry-run previews

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

The initial milestone added event generation and provider-shaped previews. Automatic sends are disabled by default; separately authorized interactive and automatic delivery commands are described below. No live recipient or real credentials were used in development verification.

## Event lifecycle

- A completed `project-scan` can create an update event only when the owner has enabled update notifications for that registered project, the scan was a complete committed public npm scan, the profile is still valid, and the exact local branch snapshot is still current and clean. Linked worktrees of the selected branch are checked too. An offline, partial, unauthorized, stale or dirty snapshot is withheld. MCP scans do not create notification events.
- A changed availability fingerprint (including current, wanted, latest and recommended versions) creates one event. An unchanged report refreshes the current local commit reference without duplicating it. A cleared report suppresses prior availability. Reappearing updates can create a new event.
- A failed local preparation can queue a sanitized failure event if enabled. Neither raw errors nor command output are included.
- A successful local apply can queue an applied event if enabled, using its verified signed transaction outcome. Such an event is labelled applied locally; BranchMint never pushes the target project or assumes its remote state.

Events, signed snapshots and local concurrency locks are saved under `~/.branchmint/notifications/{outbox,snapshots,locks}` or the supplied state directory. Do not share this directory or put it under source control. A stale lock after interruption requires inspection; the outbox will not silently override it. Project settings changes suppress older queued events until a fresh scan. Delivery attempts are recorded separately; no provider-confirmed reading or downstream delivery is implied.

## Preview and digest grouping

```bash
node src/cli.mjs project-scan --project api
node src/cli.mjs notifications-preview --project api
```

The preview groups deliveries by the authorized recipient hash, channel, frequency and calendar bucket. Managers can use a separate daily/weekly digest while developers get on-change alerts. Buckets use the local system timezone at event creation; actual digest delivery scheduling/quiet hours and a configurable timezone remain future work.

Previews are generated only from currently authorized project settings. Stale availability events are omitted if the local snapshot moved or became dirty. Historical applied/failure events are local evidence, not remote verification. Preview payloads omit actual destination addresses, repository paths, raw errors, credentials and source files. Package names in report previews are restricted to known public provenance; use only projects whose package metadata can be disclosed.

## Adapter foundation

Pure renderers produce non-sending payload previews for Email, Slack, Microsoft Teams Workflows, Google Chat, Discord, Telegram, Mattermost, Rocket.Chat, Webex, Matrix and custom webhook. Mention-safe display and message length bounds are applied. An adapter preview is not a verified live integration. User-configured endpoint/recipient authorization, OS credential-vault access, provider authentication, retries/rate limits, idempotent delivered-state receipts and delivery scheduling must be implemented and verified before enabling delivery. No Approve/Apply controls are embedded in notifications; approvals stay in BranchMint.

Official formatting references: [Teams Workflows webhook cards](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook), [Google Chat webhooks](https://developers.google.com/workspace/chat/quickstart/webhooks), [Discord incoming webhooks](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), [Telegram Bot API](https://core.telegram.org/bots/api). See [project and notification settings](PROJECTS-AND-NOTIFICATIONS.md) for the two-step setup model and supported channel plans.

## Local scan scheduler (5B)

Schedule configuration is opt-in, per project, and bound to one exact allowed branch and the signed project profile. Default interval is 24 hours; choose 1, 3, 6, 12, 24, or 168 hours (weekly). Existing projects are disabled until the owner explicitly enables a schedule. Schedule state is signed and retained separately in `~/.branchmint/scheduler`. Changing a profile invalidates its previous schedule until reconfigured. Nothing is added to the monitored repository.

```bash
node src/cli.mjs scheduler-save --project api --branch main --hours 24
node src/cli.mjs scheduler-status
node src/cli.mjs scheduler-tick --project api --now
node src/cli.mjs scheduler-watch
```

The foreground scheduler checks local due-state every minute (not the npm registry every minute). The runner scans only a clean current snapshot of the configured branch and only under existing explicit public npm authorization. Completion schedules the next interval; a missed interval results in one catch-up scan, not a replay of missed scans. Incomplete/failed/dirty scans defer with bounded exponential retry, starting at 15 minutes up to 6 hours. Concurrent attempts and changes to configuration are blocked by a per-project lock; a stale lock after process interruption requires manual inspection. Use `scheduler-save --project api --disable` to disable. Manual `project-scan` remains available independently.

The watch command requires the machine and process to remain running. No Windows Task Scheduler task, service, credential vault or external delivery is installed by this milestone. Queued events are preview-only. No LLM calls, dependency changes, commits, notifications to real recipients, or repository CI scheduling occur automatically.

## Delivery-attempt foundation (5B-B)

The delivery engine accepts an explicitly provided transport only after an exact project confirmation. Initial tests used injected synthetic transports only; the following checkpoint adds a separate, explicitly interactive HTTPS delivery command and Windows user-protected credential storage. `delivery-status --project api` reads signed attempts (not recipient addresses or tokens). Normal preview and scan-only scheduler commands never send messages; the separate opt-in worker is described below.

- Re-evaluate current signed project, recipient identity, local branch freshness and digest due window immediately before each attempt. Recipients need a non-secret connection reference. Daily/weekly groups become due only after the local calendar bucket closes. Each pass handles at most ten groups, with up to three events per attempt; messages include compact event summaries and local-state labels.
- Persist a signed pending attempt before handing off; accepted means transport acceptance, not proof of reading or delivery. Confirmed non-sends can retry at most four total attempts, with 5/10/20-minute backoff and a bounded provider retry-after value. A permanent rejection, exhausted budget, ambiguous result, thrown transport error, timeout (15 seconds by default with abort signal), or interrupted pending attempt never blindly retries. A single project delivery lock blocks overlap; stale locks require inspection.
- Receipts retain hashed recipient identity, event IDs, timing and status only. No destination addresses, webhook URLs, provider errors, message bodies, or token values are persisted. Actual network adapters must classify outcomes conservatively, resolve credentials through an approved vault, verify endpoints and recipients, and be separately tested before live delivery is enabled. The scan-only scheduler remains non-sending; separate delivery commands require local confirmation.

## Five fixed-origin HTTPS providers and Windows vault (5B-C1)

Initial transport implementations: Slack Incoming Webhooks, Microsoft Teams Workflows with signed anonymous trigger URLs (not retired Office connectors or OAuth-only flows), Google Chat incoming webhooks, Discord incoming webhooks with wait=true, and Telegram Bot API. Endpoints are strictly provider-allowlisted HTTPS, no redirects or embedded login credentials. Users must verify the webhook is created for the shown destination; an alias does not prove a provider-side channel identity. Telegram uses the configured exact chat ID/username. HTTP 429 honors bounded retry-after; definitive rejected requests are not retried; unclear responses, 5xx, unexpected successful response bodies and network failures are unknown and never blindly retried. For Teams, HTTP acceptance means the workflow received the request, not that its downstream Teams post succeeded.

Windows connection values are encrypted using .NET ProtectedData / DPAPI CurrentUser with recipient-specific entropy. The BranchMint-owned state file contains encrypted ciphertext, integrity signature and recipient hash, never plaintext URL/token. Data passes by stdin to a constant script; no secret in argv, JSON configuration, history, Git, or logs. No access to existing system credentials. At that checkpoint other OS platforms failed closed; the following native vault checkpoint adds macOS/Linux. No plaintext fallback. Same-user malware, administrator access, machine backup/restore and managed service accounts require separate security review.

```bash
node src/cli.mjs connection-status --project api
node src/cli.mjs connection-save --project api --ref work-chat
node src/cli.mjs connection-save --project api --ref work-chat --replace
node src/cli.mjs delivery-send --project api
node src/cli.mjs connection-remove --project api --ref work-chat
```

The terminal prompts for the value with input hidden. The human must configure one existing project recipient with a non-secret unique connection reference, check the intended channel and destination, and confirm the save/rotation; secret values are not printed or given to MCP. Manual delivery shows the eligible configured destinations and preview and requires exact project confirmation; no automatic sends have been enabled during development and no actual endpoint test has been performed. Unconfigured/unsupported channels are skipped. Delivery history is retained without destination addresses. At this checkpoint, email and additional provider transports were still preview-only; the following checkpoint implements them. macOS/Linux vaults are still future work.

Official references: [Slack webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/), [Teams Workflows](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook), [Power Automate trigger migration](https://learn.microsoft.com/en-us/troubleshoot/power-platform/power-automate/flow-run-issues/triggers-troubleshoot), [Google Chat webhooks](https://developers.google.com/workspace/chat/quickstart/webhooks), [Discord webhook API](https://docs.discord.com/developers/resources/webhook), [Telegram Bot API](https://core.telegram.org/bots/api), [DPAPI .NET](https://learn.microsoft.com/en-us/dotnet/standard/security/how-to-use-data-protection).

## SMTP and remaining messaging transports (5B-C2)

- Email: pinned Nodemailer SMTP with certificate-verified implicit TLS on port 465 or required STARTTLS on 587. No port 25, insecure fallback, filesystem/URL attachments, arbitrary recipient headers or credential logging. SMTP acceptance is not inbox delivery. Explicit SMTP 4xx/5xx refusals are differentiated from unknown network outcomes. Connection setup uses the hidden terminal prompt with JSON containing host, port, user, password and from; no real credentials are needed for development tests.
- Webex: fixed `webexapis.com/v1/messages` endpoint, bearer token in encrypted connection storage and exact configured room ID.
- Mattermost and Rocket.Chat: explicit incoming webhook URL bound to configured recipient reference. Matrix/Element: JSON containing homeserver (HTTPS origin), accessToken and an explicit unencryptedRoom:true assertion, exact room ID and idempotent PUT transaction ID. End-to-end encrypted Matrix rooms are unsupported; the owner must confirm that the selected room is unencrypted. Custom webhook: explicitly approved HTTPS URL and simple BranchMint JSON body only; generic non-success responses are unknown, never automatically retried.
- Custom webhook hosts and SMTP hosts require a public DNS hostname. Resolve all A records, reject any private, loopback, link-local, reserved or mixed answers, pin the chosen public IPv4 address for the connection, verify TLS against the original hostname and refuse redirects. IPv6-only, self-hosted private-network endpoints and certificate exceptions are intentionally not supported in this alpha. Provider-specific OAuth flows are not implemented.
- All eleven configured channels now have transport code paths and synthetic adapters/guard tests. Explicit interactive delivery or a separately saved automatic delivery policy on supported Windows vault can use real credentials. No actual provider account, endpoint or SMTP server was contacted by development verification.

References: [Nodemailer SMTP](https://nodemailer.com/smtp), [message configuration](https://nodemailer.com/message), [Rocket.Chat incoming webhook](https://docs.rocket.chat/apidocs/execute-incoming-webhook), [Webex messages](https://developer.webex.com/messaging/docs/api/v1/messages), [Matrix Client-Server API](https://spec.matrix.org/latest/client-server-api/).

## 5D: automatic delivery and Windows startup

Automatic package checking and automatic external delivery are independent opt-ins. The local worker can scan and queue without delivery consent. To enable dispatch, the owner must save the exact current project and recipient list, with each encrypted connection generation bound into a signed policy. Changes to project settings or credential rotation invalidate the corresponding permission; authorization cannot silently expand to newly configured destinations. Disabling takes effect for future attempts; an already in-flight message may have been accepted.

```bash
node src/cli.mjs auto-delivery-save --project api
node src/cli.mjs auto-delivery-status --project api
node src/cli.mjs worker-tick
node src/cli.mjs worker-watch
node src/cli.mjs auto-delivery-save --project api --disable
```

Worker scans only opted-in exact local branches. Availability notifications also require a sufficiently recent complete public scan, current clean branch snapshot and no later incomplete scan attempt; historical applied/failure events retain their explicit local-state labels. Due digest buckets and retry records are checked each minute; no upgrade, AI request, remote Git push or repository CI job is performed. With no valid auto-delivery policy, there is no external send.

```bash
node src/cli.mjs startup-status
node src/cli.mjs startup-enable
node src/cli.mjs startup-disable
```

Windows startup is opt-in and uses a deterministic, installation-specific Task Scheduler task under the current interactive signed-in user, limited privileges, no stored password, no elevation, no duplicate simultaneous worker. It starts a hidden local worker now and after sign-in; disabling removes only the matching BranchMint task. It cannot run while powered off or asleep, and it requires the configured installation path and signed-in user. A future installer must manage this stable path. The startup plan and confirmation flow were tested with mock execution and PowerShell syntax parsing; an actual native task has not been installed or verified on a live machine. The next checkpoint adds the macOS/Linux adapters; native integration validation remains a release gate.

## 5E macOS and Ubuntu/Linux user integration

On macOS the native connection backend uses the user's Keychain; on Linux it explicitly selects the persistent Secret Service backend (GNOME Keyring/KWallet-compatible), not the transient kernel keyring. The pinned optional native package is loaded only when needed. Only BranchMint-owned hashed credential references are used; signed generation metadata includes an integrity check on the stored value to detect out-of-band changes. No plaintext fallback; unavailable/locked keyring, unsupported native binary or missing desktop service prevents delivery. Native calls run in a bounded child process with secret input over stdin, never argv. Windows retains CurrentUser DPAPI.

The startup commands select the native user mechanism: macOS LaunchAgent in the user's Library/LaunchAgents and Linux systemd user service in ~/.config/systemd/user. Explicit permission is required; no root, sudo, global service or user linger changes. Start and remove only exact installation-specific files, refuse conflicting files or orphaned service state. A signed-in desktop session and supported credential service must exist; if the PC is sleeping or off, missed checks catch up later.

These macOS/Linux code paths were validated using mock keyring and service managers on Windows; actual macOS Keychain, Linux Secret Service, launchd and systemd integration are still platform release gates. Native package binary signing/distribution and third-party license notices need review before publishing. No actual native OS credentials or startup services have been created during development.
