//! Strict diagnostic intake for a narrow, single-direct NuGet upgrade.
//! These observations are NOT authenticated runtime provenance. No execution,
//! transaction or approval path accepts them. A future trusted, isolated
//! runner must independently produce and bind its own evidence.
use crate::{Result, approval::Change, nuget_upgrade, resolution::LockDelta};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeSet,
    io::{Cursor, Read},
};
use zip::{CompressionMethod, ZipArchive};

const SERVICE_INDEX: &str = "https://api.nuget.org/v3/index.json";
const SIGNER_RESOURCE: &str =
    "https://api.nuget.org/v3-index/repository-signatures/5.0.0/index.json";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const SDK_VERSION: &str = "10.0.405";
const SDK_ARCHIVE_SHA512: &str = "04194d97c08e371b9a91fa0617ad23dc6b228d3f7c776201c01af1433d569f95f3f30c88c6617c3bbc70f54eb8b4c4333a8b02bdb3ec80fb684dce54e2a37da5";
const SDK_BINARY_SHA512: &str = "c8fa43d436dc4063175fc8eb24242b09ef6eec5a27ed9d885a003ba3ca479bbcad0e208778e8b47a4fca2084dd9d0eced08b7a7f4e9ee03520395840a0f0d5be";
const MAX_LOG: usize = 128 * 1024;
const MAX_METADATA: usize = 1024 * 1024;
const MAX_ARCHIVE: usize = 16 * 1024 * 1024;
const MAX_EXPANDED: u64 = 64 * 1024 * 1024;
const MAX_AGE_MS: u64 = 5 * 60 * 1000;

/// This is the reviewed synthetic SDK identity, NOT a production SDK
/// discovery/trust implementation. All observations remain untrusted.
pub struct SdkObservation<'a> {
    pub version_stdout: &'a [u8],
    pub exit_code: i32,
    pub sdk_archive_sha512: &'a str,
    pub dotnet_binary_sha512: &'a str,
}
pub struct RegistryObservation<'a> {
    pub index_url: &'a str,
    pub index_json: &'a [u8],
    pub signer_url: &'a str,
    pub signer_json: &'a [u8],
    /// Compact exact-ID listed-version metadata from the official registration parser.
    pub registration_url: &'a str,
    pub registration_json: &'a [u8],
    pub observed_ms: u64,
    pub inspection_ms: u64,
}
pub struct PackageObservation<'a> {
    pub archive: &'a [u8],
    pub archive_sha512: &'a str,
    pub verification_exit: i32,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
}
pub struct RestoreObservation<'a> {
    /// Observed original tracked-tree path inventory; caller has NOT proven it
    /// exhaustive or all entries regular, so it remains diagnostic.
    pub tracked_paths: &'a [String],
    pub generated_config: &'a [u8],
    pub restore_environment: &'a [(&'a str, &'a str)],
    /// Exact generated/locked restores must each have a successful exit.
    pub exits: [i32; 4],
    pub baseline_after_locked: &'a [u8],
    pub candidate_after_locked: &'a [u8],
}
pub struct PairObservation<'a> {
    pub project_path: &'a str,
    pub old_manifest: &'a [u8],
    pub old_lock: &'a [u8],
    pub new_manifest: &'a [u8],
    pub new_lock: &'a [u8],
    pub changes: &'a [Change],
    pub sdk: SdkObservation<'a>,
    pub registry: RegistryObservation<'a>,
    pub baseline_package: PackageObservation<'a>,
    pub candidate_package: PackageObservation<'a>,
    pub restore: RestoreObservation<'a>,
}
/// Shape-only result. It cannot be converted into a prepared pair or signed
/// receipt; provenance and runtime isolation are *not* established.
#[derive(Debug)]
pub struct DiagnosticOnly {
    delta: Vec<LockDelta>,
    observed_baseline_archive_sha512: String,
    observed_candidate_archive_sha512: String,
    observed_signer_list_sha256: String,
}
impl DiagnosticOnly {
    pub fn delta(&self) -> &[LockDelta] {
        &self.delta
    }
    pub fn observed_archive_digests(&self) -> (&str, &str) {
        (
            &self.observed_baseline_archive_sha512,
            &self.observed_candidate_archive_sha512,
        )
    }
    pub fn observed_signer_list_digest(&self) -> &str {
        &self.observed_signer_list_sha256
    }
    /// Always false, regardless of supplied observations.
    pub fn production_activation(&self) -> bool {
        false
    }
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn sdk_shape(s: &SdkObservation<'_>) -> Result<()> {
    if s.exit_code != 0
        || std::str::from_utf8(s.version_stdout)
            .ok()
            .is_none_or(|s| s != format!("{SDK_VERSION}\n") && s != format!("{SDK_VERSION}\r\n"))
        || s.sdk_archive_sha512 != SDK_ARCHIVE_SHA512
        || s.dotnet_binary_sha512 != SDK_BINARY_SHA512
    {
        return Err("Unexpected observed SDK identity; trusted runtime gate remains closed".into());
    }
    Ok(())
}
fn signer_list(r: &RegistryObservation<'_>) -> Result<BTreeSet<String>> {
    if r.index_url != SERVICE_INDEX
        || r.signer_url != SIGNER_RESOURCE
        || r.index_json.len() > MAX_METADATA
        || r.signer_json.len() > MAX_METADATA
        || r.observed_ms == 0
        || r.inspection_ms
            .checked_sub(r.observed_ms)
            .is_none_or(|age| age > MAX_AGE_MS)
    {
        return Err("Wrong or stale observed official repository signer source".into());
    }
    let index = crate::upgrade_pnpm::strict_json(r.index_json)?;
    let resources = index
        .get("resources")
        .and_then(Value::as_array)
        .ok_or("Missing resource list")?;
    let matching: Vec<_> = resources
        .iter()
        .filter(|e| e.get("@type").and_then(Value::as_str) == Some("RepositorySignatures/5.0.0"))
        .collect();
    if resources.len() > 512
        || matching.len() != 1
        || matching[0].get("@id").and_then(Value::as_str) != Some(SIGNER_RESOURCE)
    {
        return Err("Ambiguous repository signature resource".into());
    }
    let metadata = crate::upgrade_pnpm::strict_json(r.signer_json)?;
    if metadata.get("allRepositorySigned").and_then(Value::as_bool) != Some(true) {
        return Err("Source does not assert all packages repository signed".into());
    }
    let certs = metadata
        .get("signingCertificates")
        .and_then(Value::as_array)
        .ok_or("Missing signer certificates")?;
    if certs.is_empty() || certs.len() > 32 {
        return Err("Invalid signer set size".into());
    }
    let mut fps = BTreeSet::new();
    for cert in certs {
        let fp = cert
            .get("fingerprints")
            .and_then(|f| f.get(SHA256_OID))
            .and_then(Value::as_str)
            .ok_or("Missing signer fingerprint")?;
        let expected_cert_url =
            format!("https://api.nuget.org/v3-index/repository-signatures/certificates/{fp}.crt");
        if !hex(fp, 64)
            || fp.bytes().any(|b| b.is_ascii_uppercase())
            || cert.get("contentUrl").and_then(Value::as_str) != Some(expected_cert_url.as_str())
            || ["subject", "issuer", "notBefore", "notAfter"]
                .iter()
                .any(|key| {
                    cert.get(key)
                        .and_then(Value::as_str)
                        .is_none_or(|v| v.is_empty() || v.len() > 512)
                })
            || !fps.insert(fp.to_ascii_uppercase())
        {
            return Err("Malformed or duplicate repository signing certificate".into());
        }
    }
    Ok(fps)
}
fn verify_listing(r: &RegistryObservation<'_>, name: &str, old: &str, new: &str) -> Result<()> {
    let index = crate::upgrade_pnpm::strict_json(r.index_json)?;
    let resources = index
        .get("resources")
        .and_then(Value::as_array)
        .ok_or("Missing service resources")?;
    let matched: Vec<_> = resources
        .iter()
        .filter(|e| e.get("@type").and_then(Value::as_str) == Some("RegistrationsBaseUrl/3.6.0"))
        .collect();
    let base = "https://api.nuget.org/v3/registration5-gz-semver2/";
    let expected = format!("{base}{}/index.json", name.to_ascii_lowercase());
    if matched.len() != 1
        || matched[0].get("@id").and_then(Value::as_str) != Some(base)
        || r.registration_url != expected
        || r.registration_json.len() > MAX_METADATA
    {
        return Err("Wrong observed official package registration".into());
    }
    let data = crate::upgrade_pnpm::strict_json(r.registration_json)?;
    let versions = data
        .get("versions")
        .and_then(Value::as_array)
        .ok_or("Missing registration versions")?;
    if versions.is_empty() || versions.len() > 5000 {
        return Err("Unsupported registration evidence size".into());
    }
    let mut seen = BTreeSet::new();
    let mut listed = BTreeSet::new();
    for v in versions {
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .ok_or("Missing registration package identity")?;
        let version = v
            .get("version")
            .and_then(Value::as_str)
            .ok_or("Missing registration version")?;
        let is_listed = v
            .get("listed")
            .and_then(Value::as_bool)
            .ok_or("Unknown listing state")?;
        if !id.eq_ignore_ascii_case(name)
            || version.len() > 192
            || !seen.insert(version.to_ascii_lowercase())
        {
            return Err("Ambiguous registration identity or version".into());
        }
        if is_listed {
            listed.insert(version);
        }
    }
    if !listed.contains(old) || !listed.contains(new) {
        return Err("Original and target must both be explicitly listed stable versions".into());
    }
    Ok(())
}
fn content_hash(s: &str) -> bool {
    s.len() == 88
        && STANDARD
            .decode(s)
            .is_ok_and(|b| b.len() == 64 && STANDARD.encode(b) == s)
}
/// Deliberately only one root, one net10.0 Direct package, no transitive
/// graph. Structural parser has already checked the manifest and lock.
fn locked_identity(raw: &[u8]) -> Result<(String, String, String)> {
    let v = crate::upgrade_pnpm::strict_json(raw)?;
    let tfms = v
        .get("dependencies")
        .and_then(Value::as_object)
        .ok_or("Missing NuGet graph")?;
    if tfms.len() != 1 {
        return Err("Unsupported target framework graph".into());
    }
    let packages = tfms
        .get("net10.0")
        .and_then(Value::as_object)
        .ok_or("Expected net10.0 lock")?;
    if packages.len() != 1 {
        return Err("Only one exact direct package is supported in this diagnostic".into());
    }
    let (name, e) = packages.iter().next().ok_or("Missing direct package")?;
    let version = e
        .get("resolved")
        .and_then(Value::as_str)
        .ok_or("Missing locked version")?;
    let hash = e
        .get("contentHash")
        .and_then(Value::as_str)
        .ok_or("Missing NuGet content hash")?;
    if !crate::nuget::package_name(name)
        || e.get("type").and_then(Value::as_str) != Some("Direct")
        || e.get("dependencies")
            .is_some_and(|v| v.as_object().is_none_or(|v| !v.is_empty()))
        || !content_hash(hash)
    {
        return Err("Unsupported or invalid direct NuGet graph".into());
    }
    Ok((name.clone(), version.into(), hash.into()))
}
fn transcript_text(raw: &[u8]) -> Result<&str> {
    if raw.len() > MAX_LOG {
        return Err("Verifier output exceeds bound".into());
    }
    let text = std::str::from_utf8(raw)?;
    if text
        .bytes()
        .any(|b| b < 32 && !b"\r\n\t".contains(&b) || b == 127)
    {
        return Err("Nontext verifier output".into());
    }
    Ok(text)
}
fn inspect_transcript(
    p: &PackageObservation<'_>,
    name: &str,
    version: &str,
    hash: &str,
    signers: &BTreeSet<String>,
) -> Result<()> {
    if p.verification_exit != 0 || !p.stderr.is_empty() {
        return Err("NuGet verifier failed or emitted stderr".into());
    }
    let text = transcript_text(p.stdout)?;
    let lines: Vec<_> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() > 2000 || lines.iter().any(|l| l.len() > 2048) {
        return Err("Verifier output shape exceeds bound".into());
    }
    // An exit-zero verify can report warnings. Do not downgrade them, and
    // never accept unavailable online revocation or unknown chain status.
    for line in &lines {
        let lower = line.to_ascii_lowercase();
        if lower == "finished with 0 errors and 0 warnings." {
            continue;
        }
        if lower.contains("revocationstatusunknown")
            || lower.contains("offlinerevocation")
            || lower.contains("unable to check revocation")
            || lower.contains("revocation server could not")
            || lower.contains("failed")
            || lower.contains("untrusted")
            || lower.contains("not trusted")
            || lower.contains("revoked")
            || lower.contains("warn")
            || lower.contains("error")
            || lower.contains("nu30")
            || lower.starts_with("finished with ")
        {
            return Err("NuGet signature or revocation evidence is incomplete".into());
        }
    }
    let identity = format!("{name}.{version}");
    let expects = format!("Verifying {identity}");
    let hash_line = format!("Content hash: {hash}");
    let success = format!("Successfully verified package '{identity}'.");
    let verified: Vec<_> = lines
        .iter()
        .filter(|l| {
            l.starts_with("Verifying ")
                && !l.starts_with("Verifying the ")
                && !l.starts_with("Verifying author ")
                && !l.starts_with("Verifying repository ")
        })
        .collect();
    if verified.len() != 1
        || *verified[0] != expects.as_str()
        || lines
            .iter()
            .filter(|l| l.starts_with("Content hash:"))
            .count()
            != 1
        || !lines
            .windows(2)
            .any(|pair| pair == [expects.as_str(), hash_line.as_str()])
        || lines
            .iter()
            .filter(|l| l.starts_with("Successfully verified package "))
            .count()
            != 1
        || lines.last() != Some(&success.as_str())
    {
        return Err("Missing or ambiguous exact package identity, content hash or success".into());
    }
    let block: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == "Signature type: Repository")
        .map(|(i, _)| i)
        .collect();
    if block.len() != 1 {
        return Err("No unique observed repository signature".into());
    }
    let idx = block[0];
    if lines
        .iter()
        .position(|l| *l == hash_line.as_str())
        .is_none_or(|i| i >= idx)
    {
        return Err("Repository block must follow exact package identity and content hash".into());
    }
    let service = format!("Service index: {SERVICE_INDEX}");
    if lines.get(idx + 1) != Some(&service.as_str())
        || lines
            .iter()
            .filter(|l| l.starts_with("Service index:"))
            .count()
            != 1
    {
        return Err("Repository signature service index mismatch".into());
    }
    let leaf_start = lines
        .iter()
        .enumerate()
        .skip(idx + 2)
        .take(5)
        .find(|(_, l)| {
            matches!(
                **l,
                "Verifying the repository countersignature with certificate: "
                    | "Verifying the repository countersignature with certificate:"
                    | "Verifying the repository primary signature with certificate: "
                    | "Verifying the repository primary signature with certificate:"
            )
        })
        .map(|(i, _)| i)
        .ok_or("Missing repository leaf certificate")?;
    let leaf_lines: Vec<_> = lines
        .iter()
        .skip(leaf_start + 1)
        .take_while(|l| !l.starts_with("  Issued by:"))
        .take(5)
        .filter_map(|l| l.strip_prefix("  SHA256 hash: "))
        .collect();
    if leaf_lines.len() != 1
        || !hex(leaf_lines[0], 64)
        || !signers.contains(&leaf_lines[0].to_ascii_uppercase())
    {
        return Err("Observed repository leaf fingerprint is not uniquely trusted".into());
    }
    Ok(())
}
fn archive_shape(data: &[u8], expected_hash: &str, name: &str) -> Result<String> {
    if data.is_empty() || data.len() > MAX_ARCHIVE || !hex(expected_hash, 128) {
        return Err("NuGet archive exceeds bounds or has no recorded digest".into());
    }
    let actual = format!("{:x}", Sha512::digest(data));
    if actual != expected_hash {
        return Err("Observed archive bytes differ from expected digest".into());
    }
    let mut z = ZipArchive::new(Cursor::new(data))?;
    if z.is_empty()
        || z.len() > 1000
        || z.offset() != 0
        || !z.comment().is_empty()
        || z.has_duplicate_names()
    {
        return Err("Unsupported NuGet ZIP envelope".into());
    }
    z.validate_header_consistency()?;
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    let mut signature = false;
    let mut nuspec = false;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let path = f.name()?.into_owned();
        let trimmed = path.trim_end_matches('/');
        if path.len() > 300
            || trimmed.is_empty()
            || path.starts_with('/')
            || path.contains('\\')
            || trimmed.split('/').any(|x| {
                x.is_empty()
                    || x == "."
                    || x == ".."
                    || x.ends_with(['.', ' '])
                    || !x
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-[ ]".contains(&b))
            })
            || trimmed.split('/').any(|x| {
                let stem = x.split('.').next().unwrap_or("").to_ascii_uppercase();
                matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    || ["COM", "LPT"].iter().any(|p| {
                        stem.strip_prefix(p)
                            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
                    })
            })
            || !seen.insert(trimmed.to_ascii_lowercase())
            || f.encrypted()
            || f.is_symlink()
            || !matches!(
                f.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
            || f.unix_mode()
                .is_some_and(|m| m & 0o7000 != 0 || m & 0o111 != 0 && !f.is_dir())
        {
            return Err("Unsafe NuGet package path or ZIP entry".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        let allowed = if f.is_dir() {
            matches!(
                lower.as_str(),
                "lib"
                    | "ref"
                    | "_rels"
                    | "package"
                    | "package/services"
                    | "package/services/metadata"
                    | "package/services/metadata/core-properties"
            ) || lower.starts_with("lib/")
                || lower.starts_with("ref/")
        } else if path == ".signature.p7s" {
            signature = true;
            f.size() > 0
        } else if lower == format!("{}.nuspec", name.to_ascii_lowercase()) {
            nuspec = true;
            f.size() > 0
        } else {
            matches!(lower.as_str(), "[content_types].xml" | "_rels/.rels")
                || (lower.starts_with("package/services/metadata/core-properties/")
                    && lower.ends_with(".psmdcp"))
                || ((lower.starts_with("lib/") || lower.starts_with("ref/"))
                    && (lower.ends_with(".dll")
                        || lower.ends_with(".xml")
                        || lower.ends_with(".pdb")))
                || (!lower.contains('/')
                    && (lower.ends_with(".txt")
                        || lower.ends_with(".md")
                        || lower.ends_with(".png")
                        || lower.ends_with(".jpg")
                        || lower == "license"))
        };
        if !allowed {
            return Err("Package may contain build, script, analyzer or unsupported assets".into());
        }
        total = total
            .checked_add(f.size())
            .ok_or("NuGet ZIP expanded size overflow")?;
        if total > MAX_EXPANDED {
            return Err("NuGet ZIP expanded limit".into());
        }
        // Consume bounded entries to check declared lengths and CRC.
        let expected = f.size();
        if std::io::copy(&mut (&mut f).take(expected + 1), &mut std::io::sink())? != expected {
            return Err("Corrupt package member".into());
        }
    }
    if !signature || !nuspec {
        return Err("Missing expected signature or package manifest".into());
    }
    Ok(actual)
}

/// Fixture-only deterministic local-feed config; generated by a future trusted
/// runner within its private root, never copied from an inspected repository.
pub fn diagnostic_config(name: &str, signers: &BTreeSet<String>) -> Result<Vec<u8>> {
    if !crate::nuget::package_name(name)
        || signers.is_empty()
        || signers.len() > 32
        || signers
            .iter()
            .any(|fp| !hex(fp, 64) || fp.bytes().any(|b| b.is_ascii_lowercase()))
    {
        return Err("Malformed exact feed mapping".into());
    }
    let mut xml = format!(
        "<configuration><packageSources><clear/><add key=\"verified-local\" value=\"verified-feed\"/></packageSources><packageSourceMapping><clear/><packageSource key=\"verified-local\"><package pattern=\"{name}\"/></packageSource></packageSourceMapping><config><add key=\"signatureValidationMode\" value=\"require\"/></config><trustedSigners><clear/><repository name=\"nuget.org\" serviceIndex=\"{SERVICE_INDEX}\">"
    );
    for fp in signers {
        xml.push_str(&format!("<certificate fingerprint=\"{fp}\" hashAlgorithm=\"SHA256\" allowUntrustedRoot=\"false\"/>"));
    }
    xml.push_str("</repository></trustedSigners></configuration>");
    Ok(xml.into_bytes())
}
/// Exact relative values expected in a *synthetic observation*. A real runner
/// must construct safe absolute paths in an isolated root and independently
/// establish no inherited environment, caches, credentials, proxy or network.
const OBS_ENV: &[(&str, &str)] = &[
    ("DOTNET_CLI_HOME", "cli"),
    ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
    ("DOTNET_NOLOGO", "1"),
    ("DOTNET_GENERATE_ASPNET_CERTIFICATE", "false"),
    ("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "true"),
    ("HOME", "home"),
    ("NUGET_PACKAGES", "packages"),
    ("NUGET_HTTP_CACHE_PATH", "http-cache"),
    ("NUGET_SCRATCH", "tmp"),
    ("TMPDIR", "tmp"),
    ("DOTNET_ROOT", "sdk"),
];
fn inspect_restore(
    r: &RestoreObservation<'_>,
    name: &str,
    signers: &BTreeSet<String>,
    old: &[u8],
    new: &[u8],
) -> Result<()> {
    if r.generated_config != diagnostic_config(name, signers)?
        || r.exits != [0; 4]
        || r.baseline_after_locked != old
        || r.candidate_after_locked != new
        || r.restore_environment.len() != OBS_ENV.len()
        || r.restore_environment
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            != OBS_ENV.iter().copied().collect::<BTreeSet<_>>()
    {
        return Err(
            "Unexpected feed, inherited environment, failed restore, or changed frozen lock".into(),
        );
    }
    Ok(())
}

pub fn inspect_observation(o: &PairObservation<'_>) -> Result<DiagnosticOnly> {
    sdk_shape(&o.sdk)?;
    let signers = signer_list(&o.registry)?;
    nuget_upgrade::validate_scope(
        o.project_path,
        "packages.lock.json",
        o.restore.tracked_paths,
    )?;
    let delta = nuget_upgrade::inspect_candidate_pair(
        o.project_path,
        o.old_manifest,
        o.old_lock,
        o.new_manifest,
        o.new_lock,
        o.changes,
    )?;
    let (old_id, old_v, old_hash) = locked_identity(o.old_lock)?;
    let (new_id, new_v, new_hash) = locked_identity(o.new_lock)?;
    if old_id != new_id || o.changes.len() != 1 || delta.len() != 1 || old_v == new_v {
        return Err(
            "Diagnostic requires one exact selected direct package and no graph delta".into(),
        );
    }
    verify_listing(&o.registry, &old_id, &old_v, &new_v)?;
    let old_archive = archive_shape(
        o.baseline_package.archive,
        o.baseline_package.archive_sha512,
        &old_id,
    )?;
    let new_archive = archive_shape(
        o.candidate_package.archive,
        o.candidate_package.archive_sha512,
        &new_id,
    )?;
    inspect_transcript(&o.baseline_package, &old_id, &old_v, &old_hash, &signers)?;
    inspect_transcript(&o.candidate_package, &new_id, &new_v, &new_hash, &signers)?;
    inspect_restore(&o.restore, &old_id, &signers, o.old_lock, o.new_lock)?;
    Ok(DiagnosticOnly {
        delta,
        observed_baseline_archive_sha512: old_archive,
        observed_candidate_archive_sha512: new_archive,
        observed_signer_list_sha256: crate::scan::hash(o.registry.signer_json),
    })
}

pub fn activation_blocker() -> &'static str {
    // Caller-supplied observations cannot satisfy this gate.
    "NuGet safe upgrade remains disabled: no independently trusted SDK runner, clean signature revocation proof, immutable archive/locked restore attestation, or enforced execution isolation."
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    const OLD_MANIFEST: &[u8] =
        include_bytes!("../tests/fixtures/nuget-observation/baseline/Fixture.csproj");
    const OLD_LOCK: &[u8] =
        include_bytes!("../tests/fixtures/nuget-observation/baseline/packages.lock.json");
    const NEW_MANIFEST: &[u8] =
        include_bytes!("../tests/fixtures/nuget-observation/candidate/Fixture.csproj");
    const NEW_LOCK: &[u8] =
        include_bytes!("../tests/fixtures/nuget-observation/candidate/packages.lock.json");
    const OLD_CONTENT: &str =
        "HrC5BXdl00IP9zeV+0Z848QWPAoCr9P3bDEZguI+gkLcBKAOxix/tLEAAHC+UvDNPv4a2d18lOReHMOagPa+zQ==";
    const NEW_CONTENT: &str =
        "pdgNNMai3zv51W5aq268sujXUyx7SNdE2bj1wZcWjAQrKMFZV260lbqYop1d2GM67JI1huLRwxo9ZqnfF/lC6A==";
    const OLD_FP: &str = "5A2901D6ADA3D18260B9C6DFE2133C95D74B9EEF6AE0E5DC334C8454D1477DF4";
    const NEW_FP: &str = "1F4B311D9ACC115C8DC8018B5A49E00FCE6DA8E2855F9F014CA6F34570BC482D";

    fn signer_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"allRepositorySigned":true,"signingCertificates":[
            {"fingerprints":{(SHA256_OID):OLD_FP.to_ascii_lowercase()},"contentUrl":format!("https://api.nuget.org/v3-index/repository-signatures/certificates/{}.crt",OLD_FP.to_ascii_lowercase()),"subject":"synthetic fixture","issuer":"synthetic fixture","notBefore":"2021-02-16T00:00:00Z","notAfter":"2024-05-15T23:59:59Z"},
            {"fingerprints":{(SHA256_OID):NEW_FP.to_ascii_lowercase()},"contentUrl":format!("https://api.nuget.org/v3-index/repository-signatures/certificates/{}.crt",NEW_FP.to_ascii_lowercase()),"subject":"synthetic fixture","issuer":"synthetic fixture","notBefore":"2024-02-23T00:00:00Z","notAfter":"2027-05-18T23:59:59Z"}
        ]})).unwrap()
    }
    fn index_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"resources":[{"@type":"RepositorySignatures/5.0.0","@id":SIGNER_RESOURCE},{"@type":"RegistrationsBaseUrl/3.6.0","@id":"https://api.nuget.org/v3/registration5-gz-semver2/"}]})).unwrap()
    }
    const REG_URL: &str =
        "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json";
    const REG_LIST:&[u8]=br#"{"versions":[{"id":"Newtonsoft.Json","version":"13.0.3","listed":true},{"id":"Newtonsoft.Json","version":"13.0.4","listed":true}]}"#;
    fn change() -> Change {
        Change {
            id: "nuget:Fixture.csproj:net10.0:newtonsoft.json".into(),
            category: "Direct \u{b7} net10.0".into(),
            name: "Newtonsoft.Json".into(),
            from: "13.0.3".into(),
            declared: "[13.0.3, 13.0.3]".into(),
            target: "13.0.4".into(),
            update_type: "patch".into(),
        }
    }
    /// Synthetic ZIP only: deliberately fake signature bytes. The shape
    /// validator MUST NOT turn these into authenticated provenance.
    fn fake_archive(extra: Option<&str>, marker: u8) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
        let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o644);
        for name in [
            ".signature.p7s",
            "Newtonsoft.Json.nuspec",
            "lib/net6.0/Newtonsoft.Json.dll",
        ] {
            z.start_file(name, opts).unwrap();
            z.write_all(&[marker]).unwrap();
        }
        if let Some(extra) = extra {
            z.start_file(extra, opts).unwrap();
            z.write_all(b"not executable").unwrap();
        }
        z.finish().unwrap().into_inner()
    }
    /// Synthetic clean transcript shape, not an official verify log.
    fn simulated_clean(version: &str, content: &str, fp: &str) -> String {
        format!(
            "Verifying Newtonsoft.Json.{version}\nContent hash: {content}\nSignature type: Author\nVerifying the author primary signature with certificate:\n  SHA256 hash: {}\nSignature type: Repository\nService index: {SERVICE_INDEX}\nOwners: synthetic-fixture\nVerifying the repository countersignature with certificate: \n  Subject Name: synthetic certificate\n  SHA1 hash: synthetic\n  SHA256 hash: {fp}\n  Issued by: synthetic\nSuccessfully verified package 'Newtonsoft.Json.{version}'.\n",
            "a".repeat(64)
        )
    }
    fn package<'a>(bytes: &'a [u8], digest: &'a str, log: &'a str) -> PackageObservation<'a> {
        PackageObservation {
            archive: bytes,
            archive_sha512: digest,
            verification_exit: 0,
            stdout: log.as_bytes(),
            stderr: b"",
        }
    }
    #[test]
    fn actual_fixture_structural_pair_and_synthetic_shape_do_not_activate() {
        let change = [change()];
        assert_eq!(
            crate::scan::hash(OLD_MANIFEST),
            "7500dece6a233abbecce95044dd6cc95acc7f92680268eaa9dcd85739641a3e4"
        );
        assert_eq!(
            crate::scan::hash(OLD_LOCK),
            "35852851d28fa3589ca1f53e168635ed89612d23915ed099a72ff2021d5288d7"
        );
        assert_eq!(
            crate::scan::hash(NEW_MANIFEST),
            "a39d3e1a9963a7743c0081684522a9af0c4f800496b952035f5a04a4f1afca70"
        );
        assert_eq!(
            crate::scan::hash(NEW_LOCK),
            "1208c0a0f6b4261e9301a500094df989420a7a0149a0be890854517b925f9a0b"
        );
        assert_eq!(
            nuget_upgrade::inspect_candidate_pair(
                "Fixture.csproj",
                OLD_MANIFEST,
                OLD_LOCK,
                NEW_MANIFEST,
                NEW_LOCK,
                &change
            )
            .unwrap()
            .len(),
            1
        );
        let idx = index_json();
        let signer = signer_json();
        let registry = RegistryObservation {
            index_url: SERVICE_INDEX,
            index_json: &idx,
            signer_url: SIGNER_RESOURCE,
            signer_json: &signer,
            registration_url: REG_URL,
            registration_json: REG_LIST,
            observed_ms: 1000,
            inspection_ms: 2000,
        };
        let config =
            diagnostic_config("Newtonsoft.Json", &signer_list(&registry).unwrap()).unwrap();
        let a = fake_archive(None, 1);
        let b = fake_archive(None, 2);
        let ah = format!("{:x}", Sha512::digest(&a));
        let bh = format!("{:x}", Sha512::digest(&b));
        let log1 = simulated_clean("13.0.3", OLD_CONTENT, OLD_FP);
        let log2 = simulated_clean("13.0.4", NEW_CONTENT, NEW_FP);
        let tracked = vec![
            "Fixture.csproj".to_owned(),
            "packages.lock.json".to_owned(),
            "Fixture.cs".to_owned(),
        ];
        let mut observation = PairObservation {
            project_path: "Fixture.csproj",
            old_manifest: OLD_MANIFEST,
            old_lock: OLD_LOCK,
            new_manifest: NEW_MANIFEST,
            new_lock: NEW_LOCK,
            changes: &change,
            sdk: SdkObservation {
                version_stdout: b"10.0.405\n",
                exit_code: 0,
                sdk_archive_sha512: SDK_ARCHIVE_SHA512,
                dotnet_binary_sha512: SDK_BINARY_SHA512,
            },
            registry,
            baseline_package: package(&a, &ah, &log1),
            candidate_package: package(&b, &bh, &log2),
            restore: RestoreObservation {
                tracked_paths: &tracked,
                generated_config: &config,
                restore_environment: OBS_ENV,
                exits: [0; 4],
                baseline_after_locked: OLD_LOCK,
                candidate_after_locked: NEW_LOCK,
            },
        };
        let diagnostic = inspect_observation(&observation).unwrap();
        assert!(!diagnostic.production_activation());
        assert_eq!(diagnostic.delta().len(), 1);
        // Actual cloud verify exited 0 with 8 warnings incl NU3018/NU3028.
        // This *simulated* warning transcript represents the documented residual,
        // not the lost raw CLI output. It must reject even when exit is zero.
        let warning=log2.replace("Successfully verified", "Finished with 0 errors and 8 warnings.\nwarn : NU3018: RevocationStatusUnknown\nwarn : NU3028: OfflineRevocation\nSuccessfully verified");
        observation.candidate_package.stdout = warning.as_bytes();
        assert!(inspect_observation(&observation).is_err());
        observation.candidate_package.stdout = log2.as_bytes();
        observation.restore.candidate_after_locked = OLD_LOCK;
        assert!(inspect_observation(&observation).is_err());
        observation.restore.candidate_after_locked = NEW_LOCK;
        observation.restore.generated_config=b"<configuration><packageSources><add key=\"private\" value=\"file:///unsafe\"/></packageSources></configuration>";
        assert!(inspect_observation(&observation).is_err());
        observation.restore.generated_config = &config;
        let mut inherited = OBS_ENV.to_vec();
        inherited.push(("NUGET_CERT_REVOCATION_MODE", "offline"));
        observation.restore.restore_environment = &inherited;
        assert!(inspect_observation(&observation).is_err());
        assert!(
            nuget_upgrade::verify_pair(
                "Fixture.csproj",
                OLD_MANIFEST,
                OLD_LOCK,
                NEW_MANIFEST,
                NEW_LOCK,
                &change
            )
            .is_err()
        );
    }
    #[test]
    fn signature_parser_fail_closed() {
        let signers = BTreeSet::from([OLD_FP.to_owned(), NEW_FP.to_owned()]);
        let log = simulated_clean("13.0.4", NEW_CONTENT, NEW_FP);
        let check = |s: &str| {
            inspect_transcript(
                &package(b"bytes", "", s),
                "Newtonsoft.Json",
                "13.0.4",
                NEW_CONTENT,
                &signers,
            )
        };
        assert!(check(&log).is_ok());
        for bad in [
            log.replace("Newtonsoft.Json.13.0.4", "Other.Package.13.0.4"),
            log.replace(NEW_CONTENT, OLD_CONTENT),
            log.replace(SERVICE_INDEX, "https://other.invalid/v3/index.json"),
            log.replace(NEW_FP, &"C".repeat(64)),
            log.replace("Signature type: Repository", "Signature type: Author"),
            log.replace(
                "Successfully verified package 'Newtonsoft.Json.13.0.4'.",
                "truncated",
            ),
            log.replace("Content hash:", "Content hash: duplicate\nContent hash:"),
            log.replace(
                "Successfully verified",
                "warn : NU3028: OfflineRevocation\nSuccessfully verified",
            ),
            log.replace(
                "Successfully verified",
                "Finished with 0 errors and 8 warnings.\nSuccessfully verified",
            ),
            log.replace(
                "Successfully verified",
                "error : Invalid data\nSuccessfully verified",
            ),
        ] {
            assert!(check(&bad).is_err());
        }
        let mut p = package(b"bytes", "", &log);
        p.stderr = b"unexpected warning";
        assert!(
            inspect_transcript(&p, "Newtonsoft.Json", "13.0.4", NEW_CONTENT, &signers).is_err()
        );
    }
    #[test]
    fn stale_signer_set_and_wrong_sdk_rejected() {
        let idx = index_json();
        let signer = signer_json();
        let mut r = RegistryObservation {
            index_url: SERVICE_INDEX,
            index_json: &idx,
            signer_url: SIGNER_RESOURCE,
            signer_json: &signer,
            registration_url: REG_URL,
            registration_json: REG_LIST,
            observed_ms: 1000,
            inspection_ms: 2000,
        };
        assert_eq!(signer_list(&r).unwrap().len(), 2);
        r.inspection_ms = MAX_AGE_MS + 1001;
        assert!(signer_list(&r).is_err());
        r.inspection_ms = 2000;
        r.registration_json=br#"{"versions":[{"id":"Newtonsoft.Json","version":"13.0.3","listed":true},{"id":"Newtonsoft.Json","version":"13.0.4","listed":false}]}"#;
        assert!(verify_listing(&r, "Newtonsoft.Json", "13.0.3", "13.0.4").is_err());
        r.registration_json = REG_LIST;
        assert!(verify_listing(&r, "Newtonsoft.Json", "13.0.3", "13.0.4").is_ok());
        r.signer_url = "https://evil.invalid/repository";
        assert!(signer_list(&r).is_err());
        r.signer_url = SIGNER_RESOURCE;
        r.signer_json = br#"{"allRepositorySigned":false,"signingCertificates":[]}"#;
        assert!(signer_list(&r).is_err());
        let removed = BTreeSet::from([OLD_FP.to_owned()]);
        let log = simulated_clean("13.0.4", NEW_CONTENT, NEW_FP);
        assert!(
            inspect_transcript(
                &package(b"x", "", &log),
                "Newtonsoft.Json",
                "13.0.4",
                NEW_CONTENT,
                &removed
            )
            .is_err()
        );
        let mut sdk = SdkObservation {
            version_stdout: b"10.0.405\n",
            exit_code: 0,
            sdk_archive_sha512: SDK_ARCHIVE_SHA512,
            dotnet_binary_sha512: SDK_BINARY_SHA512,
        };
        assert!(sdk_shape(&sdk).is_ok());
        sdk.dotnet_binary_sha512 = "fake";
        assert!(sdk_shape(&sdk).is_err());
    }
    #[test]
    fn archive_shape_rejects_unsafe_or_mutated_assets() {
        let a = fake_archive(None, 1);
        let digest = format!("{:x}", Sha512::digest(&a));
        assert!(archive_shape(&a, &digest, "Newtonsoft.Json").is_ok());
        assert!(archive_shape(&a, &"0".repeat(128), "Newtonsoft.Json").is_err());
        for name in [
            "build/Injected.targets",
            "buildTransitive/Unsafe.props",
            "tools/script.ps1",
            "analyzers/dotnet/Unsafe.dll",
            "contentFiles/any/any/Unsafe.cs",
            "lib/../../escape.dll",
        ] {
            let a = fake_archive(Some(name), 1);
            let h = format!("{:x}", Sha512::digest(&a));
            assert!(archive_shape(&a, &h, "Newtonsoft.Json").is_err(), "{name}");
        }
    }
}
