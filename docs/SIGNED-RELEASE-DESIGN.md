# Publisher-signed plugin release metadata — design only

## Current, simpler path

BranchMint has no auto-updater. Its local Settings can check the public GitHub releases listing after explicit permission; periodic checks are separately opt-in and use only the existing local worker. The result is HTTPS-delivered metadata, **not a publisher signature**. A newer-version notice is local and dismissible. Review the official repository README for the matching platform and use the coding host's normal marketplace update/install controls. No release asset or executable is downloaded by a BranchMint check. The current public alpha uses platform-specific native Git refs; GitHub Releases metadata must exist before the release-list check can detect versions. Do not infer a signed release from a Git ref, HTTPS connection, checksum or GitHub account name.

This manual path is sufficient until a publisher trust anchor and a reviewed release process exist. No key, signing infrastructure, dependency, manifest publication or host replacement is implemented by this design.

## Minimal future signed availability

Separate publisher verification from local state integrity. Native HMAC-signed local preferences/history prove local consistency only; never embed a shared publisher HMAC secret in a client. For future implementation use one vetted Ed25519 signature verifier and a pinned publisher public key in the native binary (dependency added only after review), rather than implementing cryptography. An alternative is a Git signed tag with a pinned key and verified tag/commit; requiring external GPG/SSH tooling and user configuration is less convenient and must not be silently assumed.

Publish one small JSON release manifest and detached signature at fixed HTTPS paths controlled by the canonical repository. The signature covers the exact serialized bytes, not reconstructed JSON. Fetch with the existing explicit opt-in, bounded size/time, fixed origin, no credentials/project/version telemetry and no following arbitrary URLs. Verify with the pinned public key **before parsing or displaying a trusted candidate**. No embedded key, untrusted key ID, checksum or URL may become a trust anchor.

Proposed manifest (schema sketch, not an actual release):

- schema version, publisher identifier and signing key ID;
- monotonic release sequence, semantic version/channel, issued/expiry timestamps;
- supported host/OS/architecture matrix, minimum runtime/OS requirements;
- immutable reviewed platform commit or tag, native binary SHA-256 and archive SHA-256;
- fixed canonical release-notes reference; no executable instructions, external dynamic asset URLs or automatic update command.

Reject unknown schema, wrong publisher, unknown key, invalid signature, malformed/oversized data, expired or future-dated manifest, downgrade/replay sequence, unsupported platform, missing hash or conflicting version/channel. Persist the highest accepted sequence and observed candidate in signed local state; no duplicate unread notice. An unavailable or invalid refresh leaves any prior verified observation visibly stale (never silently calls it current). Do not allow unsigned GitHub fallback data to overwrite a verified trusted state or trigger a signed availability alert. Platform support must match actual current OS and architecture.

## Release and key custody

1. Build and verify exact platform packages with existing CI on reviewed commits, preserve checksum/evidence and license/notice files. No automatic publication.
2. Maintainer reviews version, supported matrix and exact artifact/commit digests. External runner output is evidence, not authority.
3. Owner chooses a signing/key-custody policy; keep signing private key offline or on a dedicated hardware-backed signing device, encrypted backup controlled by owner; never commit it, embed it in an executable, expose it to an agent, or store it in ordinary CI secrets. Prefer one initial key over a complex signing service. Signing is a deliberate owner-approved release action.
4. Publish reviewed manifest and detached signature together at the fixed canonical path; test retrieval, key pin, policy and retention/rollback before advertising it. Independent user can verify with the published pinned public-key fingerprint; the fingerprint is established through a previously trusted distribution, not fetched as trust-on-first-use from the same mutable endpoint.
5. Rotation: reserve a simple documented key ID plus pinned authorized public keys; rotate in a separately reviewed release while old key remains trusted, preferably dual-sign old/new transition. If key compromised, revoke trust through independently authenticated distribution, halt signed update claims, replace trust anchor with owner-reviewed update. A compromised key cannot be fixed by trusting its own newly supplied replacement alone. Document backups and recovery before real key creation.

## Installation boundary

A valid signed manifest only proves publisher-authorized **availability** and digests. A host marketplace installation can still resolve a mutable ref or different commit. Before calling an installation verified, test whether each host supports pinning the reviewed tag/commit and whether it preserves exact package bytes/modes; alternatively verify installed native binary and asset/manifest hashes against signed values after explicit host installation. Never execute an unverified fetched artifact or replace a running executable. The plugin can remain manual-update only; user chooses host install/update/reload and retains local state. Unknown host behavior or verification failure is a blocker, not a reason to bypass host approvals.

## Tests before implementation release

Synthetic fixture key pair generated only in test memory after implementation is approved; tests use known public fixture vectors/ephemeral keys, never real publisher keys. Verify valid/invalid signature, altered manifest, untrusted key ID, expiry/future/replay/downgrade, stable/prerelease/unsupported platform, duplicate notice, stale network, bounded input, exact platform digests and host pin/rollback. No real outbound send, no live auto-install. Actual publisher custody, key creation, external manifest publication, signing and release visibility each have their own approval and verification gate.
