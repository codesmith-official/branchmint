# User guide: from first chat to a reviewed update

## 1. Choose the right scope

Start in a local coding session within a trusted Git repository. Say "Open BranchMint" or "Set up this repo and branch". The native engine verifies the available path and selected branch, rather than trusting the assistant's guesses. If the project is already registered on the same exact scope, use it instead of creating a duplicate. A projectless conversation can open the portal; for report tools, use a session scoped to the authorized repo.

Review the repository and branch in the browser. BranchMint does not switch branches. Saving preferences does not install packages, register background services or send notifications. Checking is manual by default. The optional scheduled check intervals are 1, 3, 6, 12, 24, and 168 hours; 24 hours is a reasonable starting point if you choose automation. Public npm package names need your explicit opt-in. Unknown/private/custom origins and newly unapproved names are withheld or labeled unchecked. Review candidate names, count and consent in setup.

## 2. Understand the dependency report

| Field | Meaning |
|---|---|
| Declared | Range or version stated in the manifest |
| Locked/installed | Version resolved in the selected branch's supported lockfile; not a promise about another checkout's local installation |
| Wanted | Eligible release satisfying the declared constraint, when known |
| Latest | Public registry's latest release when lookup is authorized and resolved |
| Recommended | Proposed target from the available evidence; review breaking changes before approving |
| Status | Current, patch, minor, major, other release, ignored, unchecked/unknown or unsupported/incomplete |

Ignore-for-now is not an approval. Unknown versions never count as confirmed updates or proof that everything is current. Offline, blocked, failed or incomplete checks may still contain useful local data, but never grant permission for an upgrade. Ordinary dirty working-tree reports and old history are read-only. Alpha.11 has a separate explicit Linux x64 npm workflow for unrelated changes as described below. Fresh scans and cached reports are different actions.

**npm:** the engine can report supported direct manifest and npm lockfile dependencies and prepare explicitly approved versions, with compatibility validation. Some declarations, custom registries, mixed/private origins and unsupported lock formats may remain unchecked. **Public Alpha.9:** eligible Linux x64 root pnpm v9 (direct qualification tested 9.15.9), Yarn Classic 1.22.22 and Bun 1.5.0 text lock v2 may offer a separate selected-upgrade workflow in the authenticated local portal after a fresh clean complete report. It requires exact committed packageManager pins, reviewed installed local runtimes, direct stable public pins and source verification, separate preparation/trusted-check/apply approvals and durable recovery. Yarn Berry, other platforms, Composer, supported NuGet and nested roots remain report-only. Exact per-ecosystem public package consent is required; custom/private/unverified origins and unsupported declarations remain unchecked. Nested Node and Composer/NuGet roots never authorize root npm changes. Linux synthetic resolver/archive/frozen-validation tests alone are not production execution approval. Alpha.9 provided only the exact qualified scopes above. Alpha.11 additionally enables exact Linux x64 root Yarn Berry 4.19.0 metadata v10/cacheKey10c0, independently verified npm tarball plus generated Yarn cache ZIP bytes, direct stable unscoped public leaves only; other scopes stay report-only. No automatic upgrades or MCP mutation for any alternate manager.

## 3. Prepare and review exact updates

Select only desired package IDs and target versions. Review the signed approval bound to repository, branch, commit and current evidence; prepare an isolated snapshot. Authorized npm resolution/downloads and baseline/updated checks can run your trusted scripts. Isolation is not a hardened security sandbox: never authorize scripts from an untrusted project. A failing or incomplete check blocks verified apply.

If compatibility fails, optionally request a narrowly scoped repair from your chosen AI host. Review the candidate source diff and validation; the assistant cannot approve or apply on your behalf. Keep business logic and unrelated dependencies unchanged. Apply only the verified exact files after separate local confirmation. Inspect your own Git diff; BranchMint does not commit, push, merge or deploy. If interrupted, use the documented recovery flow rather than repeating blindly.

## 4. History, automation and notification settings

Check history stores the latest 200 attempts per exact project/branch, with timestamp, source (manual/scheduled/chat), outcome, update counts where available, duration and original report. Missing or failed results do not fabricate zero counts.

Enable an optional local worker only after reviewing the OS startup plan; it needs your machine running and appropriate credentials. Missed intervals catch up once, not once for each missed scan. Actual OS startup behavior has not been attended-tested across every supported platform. Turning off the schedule and unregistering the background worker are separate actions.

In the Notifications screen you can copy a global preset or configure the chosen project independently. Select recipients/roles, events and frequency; global defaults do not overwrite an existing project's preferences. Eleven tested adapter implementations: Email (SMTP), Slack, Teams, Google Chat, Discord, Telegram, Mattermost, Rocket.Chat, Webex, Matrix/Element and custom HTTPS. Synthetic adapter tests are not proof of real provider acceptance.

For email, configure the SMTP connection using the local form and supported authenticated TLS settings. Enter secrets only into the local form; BranchMint uses a local OS credential vault. A saved connection is not necessarily authenticated. Click **Test Mail** only when ready to send one actual test to the selected recipient. The indicator shows Sending, accepted (provider acceptance is not inbox delivery), a redacted failure reason or uncertain outcome. Review the latest attempt and connection generation. On a timeout/unknown result, do not automatically retry; check provider/inbox state before making another explicit test. A failed credential or TLS check may require correcting local settings. Real delivery and current email templates have not passed public release acceptance.

## 5. Privacy and costs

Routine native checks use zero BranchMint model API tokens. Hosted AI chat/tool context and optional repair may consume the host provider's tokens. Local Git paths, committed manifest/lockfile, reports, preferences and signed state are kept locally. Optional outbound paths:
- Authorized public npm package names for metadata.
- Explicitly approved resolution/downloads and project scripts; those scripts may have their own network behavior.
- Configured notification provider and authorized recipient receive relevant payload.
- Chosen hosted AI assistant receives requested scoped tool results or repair context; its policies apply.

The local dashboard is loopback-only, authenticated, and does not automatically expose an API to a phone or another machine. Never share session tokens. The native engine is not a cloud connector; browser-only chat cannot access local projects without a supported local host.

## 6. Getting help

Use "BranchMint help" for the nine skill names, "Last report" for a cached report, and "Fresh scan" for a new check. Natural language can be English, Gujarati or Roman Gujarati. Skill picker behavior varies; no fixed slash command is guaranteed. A host reload may be needed after changing plugins. See [installation](PILOT-INSTALL.md) for unsupported architecture, missing runtime, update, uninstall and verification. Report ordinary bugs with version/platform and minimal sanitized reproduction; don't post private source or credentials. See [security guidance](SECURITY-RELEASE-DRAFT.md) before reporting vulnerabilities.

**Alpha.11, unrelated local work (Linux x64):** the local npm card explains why application is unavailable. For unrelated staged/unstaged/untracked edits with unchanged committed dependency files and configuration, choose **Check committed files**, then the explicit dirty update lane; review exact versions, authorize only exact selected local lookups, and confirm the native candidate before applying only its reviewed package pair. Tests validate committed sources, not uncommitted code. Other platforms remain clean-update/dirty-preview only. No automatic mutation or Git operation.
