# NuGet upgrade validation gate (not enabled)

The NuGet reporting adapter is read-only. This separate candidate validator does
not enable an approval, preparation, restore, compatibility check or apply
operation. The currently available Windows environment has no dotnet executable
on PATH, and there is no independently verified package-origin transport or
sandbox for executing MSBuild. The live upgrade path must remain disabled.

Supported *structural fixture* subset:

- exactly one root .csproj using Microsoft.NET.Sdk, a single netX.Y TFM and
  RestorePackagesWithLockFile=true; UTF-8, deliberately strict declarative XML
  grammar. Optional simple Nullable/ImplicitUsings properties only. Any other
  XML, entity, import, project reference, condition, build task, workspace,
  central package setting or ambiguous project shape is unsupported. A caller
  must pass validate_scope against the complete immutable tracked-tree inventory
  (no other .NET project, custom NuGet/MSBuild settings, build logic, generated
  files, ambiguous names or additional locks), and independently verify regular
  Git blobs and ancestor/user/build configuration isolation.
- lock v1 with one matching TFM; every Direct reference must match the exact
  declared range and resolved version; duplicates, unknown fields, unknown
  types, unsupported version ranges, missing graph nodes/orphans and malformed
  SHA-512 contentHash fields fail closed. No transitive pinning or multi-target
  resolution.
- all selected row IDs, exact package names, categories, requested constraints,
  original locked versions and strictly newer stable target versions validated.
  Project edit is a byte-span replacement of each approved Version attribute
  with an exact NuGet interval [target]. Other bytes remain unchanged, including
  CRLF.
- inspect_candidate_pair verifies candidate project equals exact proposed bytes;
  candidate lock matches direct package membership, selected exact target,
  unselected direct entries are unchanged, same-version content and dependency
  metadata cannot mutate, and all added/removed/changed transitive entries are
  reported by full deterministic LockDelta. This is structural inspection,
  **not** evidence that the candidate comes from NuGet's resolver or nuget.org.
- verify_pair intentionally returns a runtime/provenance gate error even for a
  structurally valid fixture. No caller can turn a fixture into a signed
  transaction.

## What must be proven before enabling anything

Microsoft warns that MSBuild restore evaluates executable build logic, including
SDK extensions from user profiles and environment-injected locations. A
temporary Git checkout alone does not sandbox MSBuild. A future implementation
would require a separately consented exact trusted SDK identity (including its
loaded assemblies), a clean external isolation boundary that prevents access to
user files/credentials and arbitrary network, a deterministic clean project
snapshot without any existing obj/ generated imports, no external
project references, and a constrained child environment/profile.

NuGet restore must be targeted to one reviewed file, with generated explicit
public-only nuget.config and package source mapping, dedicated empty package
and HTTP caches, no inherited sources/plugins/credentials, no interactive mode,
no build server reuse and no ignored source failures. The documented restore
arguments include --configfile, --packages, --no-http-cache,
--disable-build-servers, --no-dependencies, --use-lock-file, --lock-file-path
and --force-evaluate. These are a **design input**, not a safe recipe to execute
in the current product. Restore may need to discover transitive packages not in
the previous lock; disclosure to nuget.org requires separate explicit authority
for that discovery and a network policy that enforces it. Reject any unsupported
package-source/master settings instead of silently falling back.

A lock contentHash is not the same as a repository catalog packageHash. Public
registration listing does not establish the source of the locked package. The
independent verification must match each original and candidate package
identity/version/contentHash to a repository-signed exact package from the
trusted public source, with independently verified current certificate trust
and NuGet content hash semantics. Microsoft documents dotnet nuget verify
content hash support on .NET 10+, and repository signature validation/trust
settings; no signature/content hash verification transport is implemented.
Explicit user consent, provenance and compatibility are separate gates.

After any safe runtime work, perform structural pair validation and full lock
delta review, evidence-bound validation and a separate human approval before
the generic transactional apply. No auto-apply. No running build/restore against
the original user checkout.

Official documentation:
- https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-security-best-practices
- https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-restore
- https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-nuget-verify
- https://learn.microsoft.com/en-us/nuget/consume-packages/package-source-mapping
- https://learn.microsoft.com/en-us/nuget/reference/nuget-config-file
- https://learn.microsoft.com/en-us/nuget/consume-packages/installing-signed-packages
- https://learn.microsoft.com/en-us/nuget/concepts/security-best-practices
