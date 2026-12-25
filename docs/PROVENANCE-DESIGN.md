# BranchMint build provenance (candidate CI, unverified)

A real Linux Claude Code install warned that BranchMint was an unsigned compiled program from an unverified publisher. The checksum shipped beside the package only establishes byte integrity against that checksum. Do not ask users to ignore the warning. The objective is independent, verifiable evidence of where a particular build came from, without claiming that the publisher, code or installation is automatically safe.

## Proposed next release

Use GitHub's keyless artifact attestation backed by Sigstore for the **reviewed public source** at `codesmith-official/branchmint` (repository ID `1509762258`). GitHub documents artifact attestation for public repositories on Free, Pro and Team plans. Standard GitHub-hosted public-repository runner computation is free; artifact storage and retention still have applicable billing limits. Public attestations are recorded in a public transparency log, so use only public release metadata. No private source, credentials, employer code, personal data, signing-key generation or paid signing service is required for this design.

The next version would be rebuilt, tested and attested together. Do not apply a fresh attestation to a previously downloaded opaque Alpha.4 executable: the claim must correspond to the actual trusted build.

1. After private fixes and review, publish the approved source snapshot. Confirm the public repository ID, main commit, release version, and reviewed workflow. Obtain approval for the CI run and possible artifact storage. Keep the existing release unchanged until then.
2. The candidate CI workflow adds a manual universal assembly and optional separate attestation job, restricted to the canonical public repository ID and main ref. Its four standard hosted matrix jobs must build and smoke-test the exact native packages. The assembly job verifies artifact receipts from the same source/run/attempt and uses macOS lipo, with digest and thin-slice checks. Third-party actions are pinned; no untrusted PR has OIDC permissions.
3. Ordinary build/test jobs are read-only. A separate optional public-main attestation job verifies final immutable archive, embedded MCPB and exact native executables before calling the pinned GitHub attestation action with scoped OIDC and attestation permissions. It does not publish a release, alter the default marketplace catalog, or sign an OS executable. This candidate workflow has not been dispatched or verified.

4. Attest the exact executable for marketplace installs and the final downloadable combined archive and embedded MCPB. Standalone platform pilot archives are separate artifacts and are not attested by this combined job; qualify them separately before release. Save the approved version, exact source commit, workflow/run IDs, SHA-256 digests, and verification bundles. Fresh extracted archives and fresh marketplace clones must preserve the exact attested executable bytes and required Unix executable modes. A missing/mismatched subject is a release blocker, not a warning to skip.

## Independent verification before execution

The verifier should install no tooling automatically. With a compatible GitHub CLI already available, verify the actual file downloaded/installed, not its filename or a checksum copied from a README. The expected repository ID and reviewed workflow/source digest must come from a trusted release policy; do not derive every trust input from the suspect package.

```sh
gh api repos/codesmith-official/branchmint --jq .id
# Expected: 1509762258
gh attestation verify ./branchmint   --repo codesmith-official/branchmint   --signer-workflow codesmith-official/branchmint/.github/workflows/ci.yml   --source-ref refs/heads/main   --source-digest <reviewed-public-source-sha1>   --signer-digest <reviewed-public-workflow-sha1>   --deny-self-hosted-runners --format json
```

The workflow is called directly from the reviewed public checkout, so the expected signer workflow digest and source digest must be the independently approved exact public SHA-1 commit (unless a separately reviewed workflow design changes that). Verify every delivered subject separately: outer marketplace archive, embedded MCPB and each of the three exact native executables. The official attestation action still creates the signed GitHub attestation API record when `create-storage-record: false`; that option disables the additional artifact storage record, not the attestation itself. No release or catalog is created. The exit code must indicate successful verification. Inspect the verified signing certificate's source repository identifier, not merely the repository name (names can be reused). Require every accepted result to match the expected repository ID. This is the candidate workflow path; the actual approved public run and attestation must be independently verified before use.

For offline verification, prepare on an independently trusted connected system using an authenticated official GitHub/Sigstore trust-root retrieval channel. The trusted root must be independently authenticated and approved by the user or trusted release policy, never a root from the suspect package, its bundle, an adjacent checksum, or an untrusted party. Transport the exact artifact and downloaded attestation bundle separately from the independently retrieved trusted root:

```sh
gh attestation download ./branchmint --repo codesmith-official/branchmint
gh attestation trusted-root > trusted_root.jsonl
gh attestation verify ./branchmint   --repo codesmith-official/branchmint   --bundle <downloaded-bundle.jsonl>   --custom-trusted-root trusted_root.jsonl   --signer-workflow codesmith-official/branchmint/.github/workflows/ci.yml   --source-ref refs/heads/main   --source-digest <reviewed-public-source-sha1>   --signer-digest <reviewed-public-workflow-sha1>   --deny-self-hosted-runners --format json   --jq '.[].verificationResult.signature.certificate.sourceRepositoryIdentifier'
```

Require a successful verification, a nonempty verified identifier result, and all accepted IDs equal to `1509762258`. Offline verification uses the trusted root at the time it was obtained; it does not check newly changed trust/revocation information. Check the CLI version supports these options. Do not install or execute an unverified binary merely to try this procedure.

## What this proves, and what it does not

- **Build provenance:** Sigstore verifies a cryptographic claim from a particular GitHub Actions identity about exact artifact bytes and source/workflow. This is not a code audit, an independently verified human/business identity, or proof that a host marketplace trusts this publisher.
- **Release/update authority:** the separate [signed release design](SIGNED-RELEASE-DESIGN.md) proposes an owner-controlled offline Ed25519 key and signed manifest with version/sequence/expiry/platform/digest checks. It addresses release authorization and rollback, and complements keyless build provenance. The candidate CI includes an optional public-only attestation job; no run or attestation has been verified. The owner-controlled signed release design is not implemented. Do not treat a GitHub release version or a same-repo checksum as authorization to auto-install.
- **OS/host signing:** detached attestations are not Windows Authenticode, macOS Developer ID/notarization, or a host-specific verified-publisher credential. Windows trusted signing may require a paid service or eligibility; macOS Developer ID distribution normally requires Apple Developer Program membership. Linux distribution signing follows its own conventions. Claude or Codex may continue to display its own unsigned/unverified warning. Never suppress it.

Until exact-byte verification succeeds, show **Unsigned / build provenance unverified**; after it succeeds, distinguish **Build provenance verified against the reviewed public BranchMint workflow and commit** from publisher/OS trust. Keep installation manual and opt-in.

## Acceptance gates

- Positive fixture: matching artifact digest, repository ID, workflow, source commit and ref. Negative fixtures: changed bytes, missing bundle, wrong/reused repository ID, wrong commit/ref/workflow, self-hosted provenance, invalid/expired trust material, offline failure. Fail closed; do not mistake successful JSON parsing for cryptographic verification.
- One actual approved public run: all claimed targets tested; exact released executable/archive verified with the official CLI from a fresh download/clone; license, privacy, architecture and checksum gates passed.
- Actual native host install on supported platforms remains separate acceptance. Preserve and report any host warning. Require owner approval before release publication or any live installation.

## Official references

- [GitHub artifact attestations: setup and examples](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
- [GitHub artifact attestation concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
- [GitHub offline verification and repository identity checks](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)
- [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)
- [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
- [Apple Developer ID](https://developer.apple.com/developer-id/)
- [Microsoft Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/overview)
- [Claude Code plugin installation](https://code.claude.com/docs/en/plugins/install)


**Repository boundary:** the private development Git SHA-256 source and canonical public SHA-1 source are separate histories. The public attestation workflow requires the actual public SHA-1 checkout and exact 40-character source commit in addition to the verified public repository identity; the final artifact receipt must match. Review and retain an exact tracked-source content inventory/fingerprint for the private-to-public source mapping described in [the marketplace workflow](UNIVERSAL-CLAUDE-MARKETPLACE.md). Never truncate, relabel, or attest a private SHA-256 build as a public SHA-1 build; rebuild from the separately approved public source tree. Public catalog pins likewise refer to real verified SHA-1 distribution commits only.
