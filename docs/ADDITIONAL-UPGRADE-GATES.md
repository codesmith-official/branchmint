# Additional dependency-manager upgrade gates (private development)

> Historical design/qualification contract. The public Alpha.9 release adds only independently qualified Linux x64 root pnpm v9, Yarn Classic 1.22.22 and Bun 1.5.0 text v2; all other manager/platform gates remain closed in Alpha.9. Unreleased Alpha.11 candidate adds exact Linux x64 root Berry 4.19.0 metadata v10/cacheKey10c0 direct stable unscoped public leaf only after CI #33 direct Action qualification; final release verification remains pending.

## Historical pre-Alpha.9 development record

At this recorded stage, application was limited to the established root npm
v2/v3 path. Additional reports **did not** grant permission to resolve, execute,
or write dependency changes. These historical fixture results are not current
release claims; see the status banner above. No office project was used.

## Narrow pnpm v9 review

`native/src/upgrade_pnpm.rs` derives an exact candidate manifest and checks a
before/after pair using independently authorized public npm evidence for every
resolved package, including transitive packages. It accepts only one root
importer, canonical stable versions, direct dependencies/devDependencies,
and a simple complete public tree. It rejects duplicate declarations, manager
configuration/workspaces/conflicting locks, unsupported or ambiguous source
references, peer and optional graphs, registry integrity mismatch, missing
graph coverage, changed unapproved direct versions, and changes outside exact
approved manifest fields. All package/snapshot/importer changes are returned as
a deterministic review delta. A normal pnpm integrity-only lock is not itself
proof of public provenance: exact metadata retrieved from the fixed public
origin must independently bind that version's tarball, integrity and supported
dependency graph.

`native/src/upgrade.rs` records a distinct signed **candidate review**, not an
approval receipt, in `upgrade-reviews-v1`: schema, typed adapter, root, fixed
package file names, exact clean checked-out local repository/branch/commit,
source/candidate byte digests, reviewed selections, proof digest and complete
delta. Verification re-derives the same record. It never invokes package
managers or exposes an apply path. The established npm approval, validation,
repair and recovery wire formats are unchanged. New adapters must add their
own versioned approval/run/journal readers rather than reinterpreting old npm
state. All future recoveries must persist exact original and candidate bytes
before checkout writes, refuse unrelated bytes, and have crash/fault-injection
fixtures for each supported file pair. The recovery classifier checks exact byte state; the synthetic-only journal prototype is described below.

## Runtime qualification (still blocked)

| Manager | Supported report / candidate scope | Remaining upgrade conditions |
|---|---|---|
| npm | Existing root v2/v3 signed pipeline | Existing trusted validation and run policy |
| pnpm | Root v9 simplest stable graph with independently matched public metadata | Qualify exact real pnpm v9, public-only resolver controls, frozen install with scripts disabled, reviewed delta and trusted baseline / updated tests, durable journal and user confirmation |
| Composer | Narrow root public locked project (see adapter design) | Real PHP+Composer, independently authenticated package metadata, isolated no-plugin/no-scripts process, platform-aware validation and journal |
| Yarn | Classic/Berry report, narrow text candidate checker (Classic exact dependency graph and public proof; Berry strict blocked) | Qualify installed pinned runtime and provenance; Berry cache checksum is not npm tarball integrity proof |
| Bun | Text v1 and v2/configVersion 1 report and narrow flat graph candidate checker | Real runtime, SRI and dependency graph proof, no auto trust/scripts, exact frozen checks and journal |
| NuGet | Direct locked single project/TFM report and structural candidate verifier | SDK and independent feed/identity/content-hash provenance, isolated source restrictions and trust boundary for evaluated MSBuild/restore, durable project+lock transaction |

Resolver/frozen command shapes were verified on isolated Linux public synthetic fixtures; this is not general production activation:
pnpm v9 `install --lockfile-only --ignore-scripts`, followed by
`install --frozen-lockfile --ignore-scripts` in a separately reviewed validation
snapshot. Composer targeted `update` with no plugins/scripts; Yarn Classic
lock/frozen-install controls differ from Berry immutable/cache controls; Bun
lock-only/frozen-lockfile with scripts blocked; NuGet locked restore requires
an isolated trusted SDK execution boundary. These commands alone do **not**
prove registry provenance, deny remote/non-public transitive sources, prevent
host access, or authorize changing project files. Do not execute merely
because a binary appears on PATH.

On the Windows development PC npm 11.21.3 exists; Corepack shim was not invoked.
Composer launcher invokes PHP, which was not found on PATH. pnpm, Yarn, Bun and
.NET were not found on PATH and were not installed on the personal PC.
The owner separately approved official development-runtime installation and
synthetic fixtures on the isolated cloud computer only. There verified exact
pnpm 9.15.9, Yarn Classic 1.22.22, Yarn Berry 4.19.0, Bun 1.5.0, PHP 8.4.29 /
Composer 2.11.4, and .NET SDK 10.0.405 were used for narrow synthetic tests.
Actual pnpm/Classic/Berry/Bun resolver, frozen-lock install and trusted Node
baseline/candidate validations succeeded on public synthetic fixture data with
an explicitly allowed credential-free cloud platform proxy/CA. Captured raw
lockfile bytes and independently retrieved exact public metadata are tested
offline in `native/tests/fixtures/runtime-node-2026-12-24`; no private project
or package name was used. Real output revealed Yarn Classic SHA1 fragments
(require independent official shasum), Berry generation 10 (reportable,
strict proof still blocked) and Bun text v2/configVersion 1 (explicit supported
format). The actual Berry command flag on 4.19.0 is `--mode=skip-build`, singular.

Composer's offline local-only resolver/validation fixture passed with Packagist disabled; that custom source is intentionally not a production public proof. A separate authentic public PSR metadata fixture (Composer 2.11.4/PHP 8.4.29) resolved psr/log 3.0.0 to 3.0.2 with psr/container 2.0.2 unchanged, passed strict lock/platform validation, and its raw exact lock/source proof passes the private native verifier. A separate actual official Git-source/ZIP comparison and offline verified-cache frozen Composer install passed both exact PSR fixtures, with unchanged container and lock/manifest bytes. The approved native archive comparator also matches the exact captured official/independent Git-derived ZIPs and binds the directly approved lock pair. The real integrated Linux signed native Composer fixture also passed archive-bound resolver, baseline/candidate frozen installs, trusted synthetic PHP checks, signed reopen and partial write recovery. Production Git source proof retrieval and actual user project checks remain unverified. NuGet synthetic restore/build and locked-mode readbacks ran on the cloud SDK, and the exact authorized native Windows live registration/report recheck for public Newtonsoft.Json passed (13.0.3 locked, listed stable 13.0.4). gzip decompression and inert inline index IDs are bounded and regression tested. NuGet source/package-content identity and signature revocation remain unqualified. These tests establish specific runtime
behavior on Linux, not a general production execution sandbox or Windows/macOS
host acceptance. No additional user repository access, notifications, installs
on the personal PC, or public release was authorized.

## Signed candidate preparation, validation, receipt and transaction

The private native library now binds a proposed additional-manager upgrade to a fresh
signed, configured project report, exact clean checked-out commit, typed root file pair,
exact recommended stable direct target and reviewed public package-version list.
`upgrade-intents-v1` and `upgrade-prepare-receipts-v1` require distinct local
resolver consent and optional trusted project-check consent. The resolver receipt is
single-use and held with the existing project operation lease. The initial resolver
path deliberately requires exact pinned direct dependencies/devDependencies, no
non-platform transitive graph, peer/optional/alias/workspace or custom registry.
An actual installed, pinned shell-free candidate resolver uses isolated manifest+lock,
fresh HOME/cache/temp, fixed public proofs and no ambient proxy/registry credentials.
It never bootstraps Corepack or installs a missing runtime. Before even invoking
the manager's version command, a distinct read-only runtime preview shows the
canonical executable and direct entrypoint, expected pinned version and exact
SHA256 fingerprint (including every bounded regular file in the installed
pnpm/Yarn Classic/Yarn Berry JavaScript distribution, not merely the wrapper). The owner
must explicitly confirm `TRUST RUNTIME <fingerprint-prefix>` for that exact
identity, separately from preparing packages and trusted project checks. The
signed preparation receipt binds the preview; legacy metadata-only receipts
cannot execute. Missing, changed or ambiguous runtime paths/bytes/configuration
fail closed. Exact identity is rechecked before version/resolve, before each
trusted script, in signed validation, at candidate approval and under the
canonical worktree write lease before apply. This is explicit owner trust in an
installed local runtime, not publisher verification or OS process sandboxing.
Recovery of an already-interrupted write does not require the runtime to still
exist or match its old fingerprint.

The distinct `upgrade-validations-v1` and `upgrade-receipts-v1` signed
records bind genuine successful installed-runtime validation, exact runtime identity,
approved review, and source/candidate byte digests. Separately consented Node manager
validation uses frozen installs with lifecycle hooks disabled, independent baseline and
candidate snapshots, and explicitly named trusted test/typecheck/lint/build scripts
(no implicit pre/post hooks), requiring all tracked snapshot bytes to remain exact
apart from the reviewed candidate pair. Trusted user scripts are not OS-sandboxed.
No tests available, baseline/updated failure or blocked archive provenance means no
application approval. Runtime-specific validation is not inferred from a successful
resolver. Candidate manifest/lock and proof artifacts are bounded, immutable and
signed in `upgrade-prepared-v1`; reopening verifies exact project/receipt/source,
proof and artifact digests. Synthetic test validation cannot restore as production
qualification.

Separate local approval and apply confirmations bind the validation and one-time
30-minute receipt respectively, consumed atomically before checkout writes. The
shared two-file transaction accepts only explicitly typed root pnpm, Composer,
Yarn Classic, Yarn Berry and Bun text file pairs; no arbitrary path. It locks the configured
project plus shared canonical worktree operation (including root npm), checks exact clean branch/commit,
creates durable signed before/after backup journal before first atomic replace,
rejects unrelated/staged state and replay, and recovers exact original bytes.
Pending bound journals block removing project registration; completed recovery allows
registration removal without deleting repository files/history. Recovery of a real
signed journal does not need a still-installed runtime or unexpired approval.
Narrow additional-manager checkout requires exact original bytes, including line
endings; established root npm journal/signature and line-ending behavior unchanged.

**Feature activation remains on hold:** the authenticated local portal exposes
manager readiness, a source-controlled disabled draft action and project-bound
signed candidate readback/recovery and read-only exact runtime-preview contracts. Drafting is denied before any
lookup/write for unqualified managers; reopening displays only signed review
metadata and does not enable applying. Recovery validates the exact signed
receipt, project ownership, and genuine runtime qualification, and remains
available after consent or runtime revocation for already-interrupted applies.
Actual alternate prepare/validate/approve/apply execution is not exposed through
production portal/CLI/MCP. The portal labels unqualified managers and nested
dependency roots report-only, with explicit reasons; it never offers them an
approval button. Windows
offline unit/integration tests have verified signed intent/receipt/persistence,
cross-manager synthetic transactions and actual captured Node candidate outputs
applied to disposable Git pairs. Separate actual cloud manager commands also verified
the explicit run-test marker for pnpm, Classic and Bun. The opt-in native integrated
cloud synthetic runner fixture requires the exact official Linux compiler and
owner-approved synthetic fixture routing; it is not part of ordinary offline tests.
## Actual native synthetic runtime qualification (2026-12-24)

- Verified official, isolated Linux runtimes: pnpm 9.15.9, Yarn Classic 1.22.22,
  Yarn Berry 4.19.0, Bun 1.5.0, PHP 8.4.29 with signed Composer 2.11.4.
  Actual native signed runtime trust, exact resolver, frozen baseline/candidate
  validation, persisted readback, interrupted first-file write recovery,
  fresh apply, and replay refusal passed on disposable synthetic Git fixtures.
  Yarn Berry binds independently SRI-verified raw tarballs to generated cache
  ZIP bytes, lock checksums and exact file manifests; Composer binds verified
  exact Git commit/blob and archive evidence to installed package contents.
  These routes are test-only, not enabled production adapters.
- Node fixture network access used an explicitly authorized platform loopback
  proxy/CA with no credentials or real project names. The production direct
  exact npm metadata client passed a public synthetic package test on Windows;
  the Linux managed-cloud direct request failed closed. Do not infer unrestricted
  Linux direct registry access from the synthetic manager tests.
- NuGet SDK 10.0.405 synthetic exact restore, frozen lock and build passed.
  Package archive diagnostics parse bounded evidence but cannot activate a
  manager; trusted repository-signature and certificate revocation proof is
  still unqualified. See [NuGet proof diagnostics](NUGET-PROOF-DIAGNOSTIC.md).

Production direct source/registry and archive proof retrieval, installed-runtime
trust and actual host acceptance, local review/confirmation UX and authorized
live validation remain distinct gates. At the historical stage recorded here,
production additional-manager apply stayed disabled; current qualified scopes
are listed above. Berry cache checksum is never treated as npm dist integrity;
no synthetic proof substitutes for actual production validation.
