# NuGet proof-observation diagnostic (non-production)

Base: previously reviewed isolated development native source. This additive diagnostic does not modify or enable NuGet execution, approval, resolver, dispatch or transaction paths. Its result has private fields, no serialization or activation path, and its activation accessor is permanently false. The existing `nuget_upgrade::verify_pair` remains blocked.

The narrow observation checks one tracked root SDK-style .csproj, one net10.0 direct package and no transitive graph. It checks the known synthetic SDK 10.0.405 Linux archive and dotnet executable digest/version observations, fresh exact official service index/registration and repository-signer resource observations, listed old/target versions, bounded SHA512 archive bytes and safe ZIP assets, exact lock-style canonical contentHash, single expected CLI identity and package success, repository service-index/leaf fingerprint evidence with no warnings/errors/revocation-unavailable markers, generated local-feed exact-name source mapping and required repository signer configuration, allowlisted synthetic isolated environment and exact unchanged frozen locks.

The four fixture files are exact original project/lock bytes reconstructed from prior observed tool output and verified against the captured SHA256 digests. Tests use explicitly fake ZIP/signature bytes and synthetic logs to exercise a consistent shape; they do not pretend the lost raw CLI logs or signed package archives are retained. Actual prior synthetic online/offline restore succeeded, but independent verify had revocation warnings (NU3018/NU3028) even with exit zero, so production provenance remains unverified. The diagnostic explicitly rejects that shape. No real revocation retry was attempted.

## Required future real runner

A real runner must use user-consented, independently acquired official archive bytes and signer-list freshness with trusted HTTPS, pinned signed/verified SDK archive and immutable extracted runtime tree, strict OS process/filesystem/network isolation, no inherited config/credential/provider/proxy/script/build logic and only exact authorized IDs and archives. Independently verify every archive via official NuGet tooling under generated repository-only trusted signers; require online revocation and reject every warning, malformed output, unsupported platform and timeout. Do not equate raw archive SHA512 to canonical NuGet contentHash. The CLI --certificate-fingerprint option checks primary placement (not the repository countersignature in this author-signed fixture); trust the exact repository through trustedSigners and require independently validated repository signature identity. Exact archive SHA512 and canonical contentHash are separate. Current repository signer list removal invalidates old signer claims. Historical timestamp-valid certificates may remain trusted even after current date expiry.

Then restore only an exact generated project/lock in disposable scratch against a preverified immutable local feed containing only approved archives, run locked restore and byte-frozen comparison under enforced isolated environment, and bind authentic executor-owned evidence to the signed exact project/branch/commit/manifest/lock/change receipt. Caller-supplied observation strings, fixture archives, digest assertions or booleans must never be promoted into runtime provenance. Production NuGet activation remains blocked until this runner and clean revocation proof exist.

Official references:
- https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-nuget-verify
- https://learn.microsoft.com/en-us/nuget/api/repository-signatures-resource
- https://learn.microsoft.com/en-us/nuget/reference/errors-and-warnings/nu3028
- https://learn.microsoft.com/en-us/nuget/consume-packages/installing-signed-packages
- https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-security-best-practices
- https://github.com/NuGet/NuGet.Client/blob/dev/src/NuGet.Core/NuGet.Commands/VerifyCommand/VerifyCommandRunner.cs
