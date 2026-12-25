# Security and disclosure policy (draft; owner review required)

BranchMint uses a local-first architecture: exact branch and repository scope, explicit approval before any dependency change, loopback-only authenticated portal, bounded registry lookups after permission, separately authorized notifications, and OS credential vault storage. These are design controls, not a guarantee against every vulnerability.

Before publication enable a private vulnerability-reporting channel (e.g. GitHub private vulnerability reporting) and verify that maintainers receive it. Do not ask reporters to post secrets, tokens, customer source, full private paths or private project logs in public issues. Request minimal reproduction with synthetic projects, platform/version, expected and observed behavior, and redacted relevant output. Agree affected release support and response expectations before publishing SECURITY.md. Do not claim a contact or response commitment before verifying it.

## Attribution and distribution checklist

- Owner chose MIT on 2026-12-24 for BranchMint original code; confirm rights in included artwork and docs before publication.
- Inventory exact Cargo/npm lockfiles and packaged binaries/JS/assets, including their transitive dependency licenses and any native/system runtime obligations.
- Audit bundled fonts, generated assets, icons and screenshots for provenance and redistribution permissions. A dependency manifest's license field alone does not replace the required copyright notices and license texts.
- Produce version-specific THIRD-PARTY-NOTICES and SBOM; review any missing or incompatible terms and replace/problematically licensed files before release.
- Scan release build, archives, all intended Git refs and history for credentials and private data. Independent automated scanning and review are separate gates from source unit tests.
- Verify signed artifact release, key custody, uninstall/rollback, checksums and exact license notices in extracted archives on supported platforms.

No public release, contact, signing or visibility changes are enacted by this draft.
