# Multi-project setup and global notification settings

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

## Product flow (planned UI)

1. **Define a project:** display name, local Git repository root, default branch, and other explicitly allowed branches. Choose public npm disclosure and allowed scopes separately for each project. Automatic Update Checking is an independent opt-in toggle: manual only, or every 1, 3, 6, 12, 24 (default), or 168 hours (weekly). No disclosure or automatic checks until explicitly authorized.
2. **Notification setup:** enable/disable, destination channel, developer or manager role, update/applied/failure events, frequency and manager digest. An optional **Copy Global Notification Settings** checkbox takes an editable snapshot of global defaults. It is not a live inheritance switch. A later change to global defaults does not silently change existing projects.

A separate **Global Notification Manager** edits defaults for future copies. This checkpoint implements the local profile and configuration model plus CLI; the local notification outbox and dry-run previews are also implemented; the visual wizard, live delivery adapters, OS credential vault and OS startup integration are not yet implemented. The local scheduler is available via CLI.

## Local storage

Default state root is `~/.branchmint` (Windows: `%USERPROFILE%\.branchmint`); a consistent `--state-dir` can override it. Project profiles live under `projects/<id>.json`; global notification defaults under `notifications/global.json`. Scan, plan, receipt and run history remain in their existing local directories. Files have integrity signatures, not encryption. Keep local state private; do not commit or upload it. No cloud database or repository-provider scheduler is required.

Never put SMTP passwords, bot tokens, API keys or webhook URLs into these documents. They accept non-secret channel/connection references only. Future delivery adapters must obtain credentials from an OS-backed credential vault and redact secrets from logs. Configuration alone does not send any message.

## CLI project setup

```bash
node src/cli.mjs projects
node src/cli.mjs project-save --id customer-portal --name "Customer Portal" --repo "/path/to/portal" --branch develop --allow-branch main
node src/cli.mjs project-scan --project customer-portal
```

Each profile binds to its canonical local repository root and exact existing branch names. New/updated local profiles require an interactive confirmation. Public npm lookup is disabled by default; explicitly add `--public-npm` and repeat `--allow-scope @scope` only when package-name disclosure is authorized.

```bash
node src/cli.mjs project-scan --project customer-portal --branch main
node src/cli.mjs project-scan --project customer-portal --offline-catalog "/path/to/local-catalog.json" --json
```

Saved scans/plans carry the profile ID and a digest of its configuration. A changed or removed profile blocks old approvals, preparation and apply; rescan/reapprove. Interrupted-update recovery remains available against the exact signed journal even if the profile was removed. `project-remove --id <id>` removes only local configuration, never the repository or historical artifacts. Use `project-save --replace` with the full desired branch/registry policy to edit a profile; existing notifications are preserved unless explicitly replaced. Add `--auto-check [--check-hours 1|3|6|12|24|168]` to enable automatic scans of the displayed default branch at setup, or `--manual-check` to disable. This setting is independent of notification options. The displayed project and checking configuration require one interactive confirmation. For replaced profiles, intentionally restate the checking preference; old schedule bindings are invalidated. If schedule saving fails after profile creation, the CLI reports the partial result; use scheduler-status and scheduler-save to finish. The foreground watch or future native startup integration must be running for scheduled scans.

## Global notification manager (configuration only)

Example local file `notification-settings.json` (synthetic addresses/references, not credentials):

```json
{
  "enabled": true,
  "recipients": [
    {"channel":"email","destination":"developer@example.invalid","role":"developer","connectionRef":"work-mail"},
    {"channel":"google_chat","destination":"engineering-space","role":"manager","connectionRef":"workspace-chat"}
  ],
  "frequency": "on_change",
  "managerDigest": "weekly",
  "events": {"updates":true,"applied":true,"failures":false}
}
```

```bash
node src/cli.mjs notifications-save --config "/path/to/notification-settings.json"
node src/cli.mjs notifications-show
node src/cli.mjs project-save --id api --name "API" --repo "/path/to/api" --branch develop --copy-global-notifications
```

Use `--notifications-config <local-json>` for custom per-project settings or `--disable-notifications` to turn them off. To change only notification settings via the current CLI, use `--replace` and restate the project's desired repo, branch and registry options. These commands require confirmation and never contact recipients.

### Planned channel adapters

| Launch candidates | Additional adapters |
| --- | --- |
| Email, Slack, Microsoft Teams, Google Chat, Discord, Telegram | Mattermost, Rocket.Chat, Cisco Webex, Matrix/Element, custom webhook |

The config enum anticipates these choices; **no delivery adapter is active yet**. Google Chat space webhooks are one-way and require Workspace permission. Telegram needs a configured bot and permitted destination. A custom webhook must use a vault reference, not a URL in project settings. Pure payload previews, local deduplication and local-state labels are implemented; later adapters will implement actual delivery and verified pushed-state labels. See [notification engine](NOTIFICATION-ENGINE.md).

Reference: [Google Chat webhooks](https://developers.google.com/workspace/chat/quickstart/webhooks), [Discord webhooks](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), [Telegram Bot API](https://core.telegram.org/bots/api), [Mattermost integrations](https://developers.mattermost.com/integrate/), [Rocket.Chat integrations](https://docs.rocket.chat/integrations), [Webex Messaging API](https://developer.webex.com/messaging/docs/messaging), [Matrix Client-Server API](https://spec.matrix.org/latest/client-server-api/).

## MCP multi-project mode

The owner can explicitly authorize named local profiles instead of one root. These profiles must already exist:

```json
{
  "mcpServers": {
    "branchmint": {
      "command": "node",
      "args": ["/absolute/path/to/branchmint/src/mcp.mjs"],
      "env": {
        "BRANCHMINT_PROJECT_IDS": "customer-portal,api",
        "BRANCHMINT_STATE_DIR": "/absolute/path/to/branchmint-state",
        "BRANCHMINT_PUBLIC_NPM": "1",
        "BRANCHMINT_PUBLIC_SCOPES": "@types"
      }
    }
  }
}
```

Use `BRANCHMINT_PROJECT_IDS` **or** legacy `BRANCHMINT_REPO`, never both. `list_projects` appears only in multi-project mode; list, scan, retrieve report pages and plan tools accept the original `projectId` (default branch if omitted on scan). The MCP host must explicitly authorize the project; public lookup requires both the profile and host permissions, and scoped lookup uses their intersection. Notification recipients/settings are never exposed through MCP tools. Approval, apply, configuration writes, recovery and message sending remain outside the MCP toolset.
