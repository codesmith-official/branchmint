# Security and vulnerability reporting guidance

BranchMint uses local-first controls: exact selected repository and branch, explicit approval before dependency changes, loopback-only authenticated portal, bounded authorized registry lookups, separately authorized notifications, and local OS credential vault storage. These are design controls, not proof against every vulnerability. Project commands run in a disposable snapshot, not a hardened security sandbox.

For ordinary issues, use the project's issue tracker and provide only a minimal synthetic example, platform/version, expected behavior, observed behavior and sanitized logs. Do not post passwords, tokens, customer source, private repo paths, provider credentials, report contents or exploit details publicly.

For a potential security vulnerability, **use GitHub's private vulnerability reporting option in the repository Security tab if it is enabled**. If no private option is available, do not post sensitive details in a public issue. A verified private reporting contact and maintainer response commitment remain release-readiness gates. No response-time or security-support guarantee is made.

## Before public distribution

- Review independent automated credential scanning and the release content; do not infer absence of all secrets from targeted patterns.
- Review the included exact locked Cargo archive license/notice supplement, npm runtime inventory and generated asset provenance. Original source is MIT; notices are an inventory, not a legal certification. Reassess if new dependencies, bundled OS libraries or unsupported targets are distributed.
- Verify signed artifacts/metadata, key custody, upgrade/rollback/uninstall and supported platform host acceptance.
- Confirm the private vulnerability reporting mechanism and maintainer access.
