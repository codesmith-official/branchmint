# NuGet report-only adapter

This experimental adapter reads a selected Git snapshot only. It does not run
MSBuild, dotnet, NuGet, restore, package hooks, or repository code. Project files
are hashed but not interpreted as XML. A project-specific lock report identifies
the exact tracked project path and each direct package's target framework.
Default packages.lock.json is only associated when a directory contains a single
tracked .NET project. Conventional packages.<project>.lock.json is used for
multiple projects. Missing, ambiguous, malformed or unsupported locks stay
incomplete; no transitive, central version management, custom lock paths or
framework compatibility resolution is attempted.

NuGet's package registration API provides listing state. The registry client
discovers the public nuget.org registration service through the service index,
accepts only the exact approved lowercase package ID and strict same-origin
HTTPS page links in that package path, bounds version/page counts, and rejects
missing listing state or incomplete pages. All transport tests inject synthetic
metadata; no actual dependency names are contacted. Stable numeric versions
support exact interval, minimum, inclusive and exclusive interval ranges. Floating
or prerelease constraints are unknown.

A matching version in public registration is not evidence that the project's
package was sourced there. A newer **listed stable** public release may be
shown as report-only availability; no recommended target, approval, file
change, or compatibility claim. An absence of newer public releases never
makes an unverified package current. Flat-container listings include unlisted
versions and are not used. NuGet lock contentHash excludes signature metadata;
the catalog packageHash refers to package bytes and cannot safely be equated
with it. No hash/registry-origin claim is made.

A working-tree report, incomplete Git discovery, or any tracked NuGet.Config,
Directory.Packages.props, Directory.Build.props, Directory.Build.targets or
packages.config anywhere in the discovered tree blocks NuGet registry lookups.
External/user-level settings, imports, custom lock locations, and stale
manifest-to-lock associations are not evaluated; reports consequently never
claim complete coverage. The host must separately expose and capture explicit
reviewed exact-name consent for NuGet (never reuse npm or Packagist consent).

Sources:
- https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files
- https://learn.microsoft.com/en-us/nuget/concepts/package-versioning
- https://learn.microsoft.com/en-us/nuget/consume-packages/configuring-nuget-behavior
- https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource
- https://learn.microsoft.com/en-us/nuget/api/package-base-address-resource
- https://learn.microsoft.com/en-us/nuget/api/catalog-resource
- https://github.com/NuGet/NuGet.Client/blob/dev/src/NuGet.Core/NuGet.Packaging/PackageArchiveReader.cs
- https://github.com/NuGet/Home/wiki/Nupkg-Metadata-File

Integration contract: production `scan::scan_with_lookups` (and the explicit compatibility wrapper `scan_mixed_nuget`) accepts a distinct
`nuget::Lookup`; existing callers default to offline reports. The report
contains additive `nugetReports` entries with the same shape as Composer
groups, but root is a project filename. Only rows marked
`nuget_consent_candidate` are candidates for exact-name consent. The private
portal/profile integration explicitly validates normalized names from the
reviewed branch, binds permission to that branch, and uses
`registry::NugetRegistry::fetch` only when approved. Never add these groups to
root npm approvals.
