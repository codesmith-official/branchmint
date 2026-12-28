//! Fixed-origin public npm metadata client. Scan policy decides which names
//! may be disclosed; this client cannot follow a project-provided registry URL.
use crate::{
    npm,
    repository::LIMIT,
    scan::{LookupFailure, LookupResult, Metadata},
};
use serde_json::Value;
use std::{io::Read, thread, time::Duration};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig, TlsProvider},
};

fn failure() -> LookupFailure {
    LookupFailure {
        code: "metadata_failed",
        reason: "Registry metadata lookup failed; retry or use an offline catalog.",
    }
}
pub struct PublicRegistry {
    agent: Agent,
}
impl Default for PublicRegistry {
    fn default() -> Self {
        let agent = Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_resolve(Some(Duration::from_secs(5)))
            .max_response_header_size(64 * 1024)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        Self { agent }
    }
}
impl PublicRegistry {
    pub fn fetch(&self, name: &str) -> LookupResult {
        let url = package_url(name).ok_or_else(failure)?;
        for attempt in 0..2 {
            if let Ok(mut response) = self
                .agent
                .get(url.as_str())
                .header("accept", "application/vnd.npm.install-v1+json")
                .header("accept-encoding", "gzip, identity")
                .call()
            {
                let status = response.status().as_u16();
                if status == 200 {
                    return parse_metadata_reader(response.body_mut().as_reader(), name);
                }
                if status != 429 && status < 500 {
                    return Err(failure());
                }
            }
            if attempt == 0 {
                thread::sleep(Duration::from_millis(350));
            }
        }
        Err(failure())
    }
    /// Fixed-origin exact version metadata for a separately consumed resolver intent.
    /// This method never receives an arbitrary URL; caller establishes exact consent.
    pub(crate) fn fetch_exact_release(&self, name: &str, version: &str) -> crate::Result<Value> {
        let url = exact_release_url(name, version).ok_or("Invalid public package/version")?;
        let mut response = self
            .agent
            .get(url.as_str())
            .header("accept", "application/json")
            .header("accept-encoding", "gzip, identity")
            .call()
            .map_err(|_| "Public exact metadata unavailable")?;
        if response.status().as_u16() != 200 {
            return Err("Public exact metadata unavailable".into());
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        parse_exact_release(&bytes, name, version)
            .ok_or_else(|| "Malformed or unverified exact public metadata".into())
    }
}
/// Raw independently verified public npm tarball proof. Private fields keep
/// constructed instances restricted to this source acquisition module.
pub struct BerrySourceArchive {
    name: String,
    version: String,
    proof: crate::alternative_node::upgrade::PublicProof,
    tarball: Vec<u8>,
}
impl BerrySourceArchive {
    pub fn proof(&self) -> &crate::alternative_node::upgrade::PublicProof {
        &self.proof
    }
    pub fn tarball(&self) -> &[u8] {
        &self.tarball
    }
    /// Bind actual runtime cache bytes to the independently acquired archive and
    /// the checksum from a separately validated exact lock record.
    pub fn verify_cache(
        &self,
        checksum: &str,
        bytes: &[u8],
    ) -> crate::Result<crate::archive_proof::ArchiveManifest> {
        crate::archive_proof::verify_berry_package(
            &self.name,
            &self.version,
            &self.proof.integrity,
            checksum,
            &self.tarball,
            bytes,
        )
    }
}
pub type BerrySourceArchives = std::collections::BTreeMap<(String, String), BerrySourceArchive>;
const BERRY_SOURCE_LIMIT: usize = 4 * 1024 * 1024;
const BERRY_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const BERRY_BATCH_TIMEOUT: Duration = Duration::from_secs(60);

impl PublicRegistry {
    /// Preparation primitive only. Before invoking, caller must consume exact
    /// approved intent, validate runtime identity and bind the package/version
    /// set to both snapshots. No host routing or release gate is enabled here.
    pub fn fetch_berry_sources(
        &self,
        exact: &[(String, String)],
    ) -> crate::Result<BerrySourceArchives> {
        fetch_berry_sources_with(
            exact,
            |name, version| self.fetch_exact_release(name, version),
            |url, limit| {
                let mut response = self
                    .agent
                    .get(url.as_str())
                    .header("accept", "application/octet-stream, application/gzip")
                    .header("accept-encoding", "identity")
                    .call()
                    .map_err(|_| "Public exact source tarball unavailable")?;
                if response.status().as_u16() != 200
                    || response
                        .headers()
                        .get("content-encoding")
                        .is_some_and(|value| value.to_str().ok() != Some("identity"))
                {
                    return Err("Unexpected public tarball response".into());
                }
                read_berry_source(response.body_mut().as_reader(), limit)
            },
        )
    }
}

fn berry_source_url(name: &str, version: &str) -> Option<url::Url> {
    if !npm::package_name(name) || npm::stable(version)?.to_string() != version {
        return None;
    }
    let base = name.rsplit('/').next()?;
    let mut url = url::Url::parse("https://registry.npmjs.org/").ok()?;
    {
        let mut seg = url.path_segments_mut().ok()?;
        seg.pop_if_empty();
        for piece in name.split('/') {
            seg.push(piece);
        }
        seg.push("-").push(&format!("{base}-{version}.tgz"));
    }
    Some(url)
}

fn read_berry_source(mut input: impl Read, limit: usize) -> crate::Result<Vec<u8>> {
    if limit == 0 || limit > BERRY_SOURCE_LIMIT {
        return Err("Invalid Berry source byte budget".into());
    }
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("Berry source tarball exceeds remaining budget or is empty".into());
    }
    Ok(bytes)
}

fn fetch_berry_sources_with(
    exact: &[(String, String)],
    metadata: impl Fn(&str, &str) -> crate::Result<Value>,
    download: impl Fn(&url::Url, usize) -> crate::Result<Vec<u8>>,
) -> crate::Result<BerrySourceArchives> {
    use crate::alternative_node::upgrade::PublicProof;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;
    // Validate all identities and duplicates BEFORE a single network request.
    if exact.is_empty()
        || exact.len() > 40
        || exact.iter().collect::<BTreeSet<_>>().len() != exact.len()
        || exact.iter().any(|(n, v)| berry_source_url(n, v).is_none())
    {
        return Err("Invalid Berry exact source scope".into());
    }
    let deadline = Instant::now() + BERRY_BATCH_TIMEOUT;
    let check_budget = || -> crate::Result<()> {
        if deadline.saturating_duration_since(Instant::now()) < BERRY_FETCH_TIMEOUT {
            return Err("Berry source acquisition time budget reached".into());
        }
        Ok(())
    };
    let mut total = 0usize;
    let mut sources = BTreeMap::new();
    for (n, v) in exact {
        check_budget()?;
        let proof = PublicProof::from_exact_metadata(n, v, &metadata(n, v)?)?;
        if proof.unsupported_resolution_features
            || !proof.dependencies.is_empty()
            || !proof
                .integrity
                .strip_prefix("sha512-")
                .is_some_and(|encoded| {
                    STANDARD
                        .decode(encoded)
                        .is_ok_and(|bytes| bytes.len() == 64 && STANDARD.encode(bytes) == encoded)
                })
        {
            return Err("Berry source requires direct exact public SHA512 metadata".into());
        }
        check_budget()?;
        let budget = BERRY_SOURCE_LIMIT
            .checked_sub(total)
            .ok_or("Berry source budget overflow")?;
        if budget == 0 {
            return Err("Berry source byte budget reached".into());
        }
        // The URL is constructed locally from the exact approved identity.
        // Metadata's dist URL is verified above but is never a request target.
        let bytes = download(
            &berry_source_url(n, v).ok_or("Invalid Berry source identity")?,
            budget,
        )?;
        if bytes.len() > budget || bytes.is_empty() || Instant::now() > deadline {
            return Err("Berry source acquisition budget reached".into());
        }
        crate::archive_proof::verify_berry_tarball(n, v, &proof.integrity, &bytes)?;
        total = total
            .checked_add(bytes.len())
            .ok_or("Berry source budget overflow")?;
        sources.insert(
            (n.clone(), v.clone()),
            BerrySourceArchive {
                name: n.clone(),
                version: v.clone(),
                proof,
                tarball: bytes,
            },
        );
    }
    if Instant::now() > deadline {
        return Err("Berry source acquisition time budget reached".into());
    }
    Ok(sources)
}
fn package_url(name: &str) -> Option<url::Url> {
    if !npm::package_name(name) {
        return None;
    }
    let mut url = url::Url::parse("https://registry.npmjs.org/").ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().push(name);
    Some(url)
}
fn exact_release_url(name: &str, version: &str) -> Option<url::Url> {
    let stable = npm::stable(version)?;
    if stable.to_string() != version {
        return None;
    }
    let mut url = package_url(name)?;
    url.path_segments_mut().ok()?.push(version);
    Some(url)
}
fn parse_exact_release(bytes: &[u8], name: &str, version: &str) -> Option<Value> {
    if bytes.len() > LIMIT {
        return None;
    }
    let value = crate::upgrade_pnpm::strict_json(bytes).ok()?;
    crate::alternative_node::upgrade::PublicProof::from_exact_metadata(name, version, &value)
        .ok()?;
    // Keep only exact metadata required for proof/unsupported graph checks;
    // no package author details or public scripts unrelated to lifecycle proof.
    let mut out = serde_json::Map::new();
    for k in [
        "name",
        "version",
        "dependencies",
        "optionalDependencies",
        "peerDependencies",
        "peerDependenciesMeta",
        "bundleDependencies",
        "bundledDependencies",
        "engines",
        "license",
        "bin",
        "funding",
        "os",
        "cpu",
        "libc",
        "deprecated",
    ] {
        if let Some(v) = value.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    let mut dist = serde_json::Map::new();
    for k in ["tarball", "integrity", "shasum"] {
        if let Some(v) = value.get("dist").and_then(|d| d.get(k)) {
            dist.insert(k.into(), v.clone());
        }
    }
    out.insert("dist".into(), Value::Object(dist));
    if let Some(s) = value.get("scripts") {
        let mut lifecycle = serde_json::Map::new();
        for k in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(v) = s.get(k) {
                lifecycle.insert(k.into(), v.clone());
            }
        }
        if !lifecycle.is_empty() {
            out.insert("scripts".into(), Value::Object(lifecycle));
        }
    }
    Some(Value::Object(out))
}

// Registry packuments are not repository files. The abbreviated public npm
// response for popular packages can exceed 8 MiB (Next.js is ~26 MiB).
// Stream only the fields used by a scan, never retain whole version records.
// The bound applies to reader bytes AFTER transparent gzip decoding.
const NPM_PACKUMENT_LIMIT: u64 = 48 * 1024 * 1024;
const NPM_MAX_VERSION_KEYS: usize = 20_000;
const NPM_MAX_VERSION_KEY_BYTES: usize = 100;

// Derived struct deserializers can accept positional arrays; this wire
// format requires JSON objects for the packument and dist-tags.
struct ObjectOnly<T>(T);
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
            type Value = ObjectOnly<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(ObjectOnly)
            }
        }
        deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
    }
}

#[derive(serde::Deserialize)]
struct IgnoredVersionRecord {}
#[derive(serde::Deserialize)]
struct ScanPackument {
    name: String,
    #[serde(deserialize_with = "scan_version_keys")]
    versions: Vec<String>,
    #[serde(rename = "dist-tags", default)]
    tags: Option<ObjectOnly<ScanDistTags>>,
}

#[derive(serde::Deserialize)]
struct ScanDistTags {
    latest: Option<String>,
}

fn scan_version_keys<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    struct Keys;
    impl<'de> serde::de::Visitor<'de> for Keys {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded object of npm version records")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut keys = std::collections::BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if keys.len() >= NPM_MAX_VERSION_KEYS
                    || key.is_empty()
                    || key.len() > NPM_MAX_VERSION_KEY_BYTES
                    || key.chars().any(char::is_control)
                    || !keys.insert(key)
                {
                    return Err(A::Error::custom("invalid or duplicate npm version key"));
                }
                // Registry version records are intentionally not retained or
                // interpreted here. Exact release proof uses its separate client.
                map.next_value::<ObjectOnly<IgnoredVersionRecord>>()?;
            }
            Ok(keys.into_iter().collect())
        }
    }
    deserializer.deserialize_map(Keys)
}

fn parse_metadata_reader(input: impl Read, name: &str) -> LookupResult {
    let mut reader = std::io::BufReader::new(input.take(NPM_PACKUMENT_LIMIT + 1));
    let parsed = serde_json::from_reader::<_, ObjectOnly<ScanPackument>>(&mut reader);
    if reader.into_inner().limit() == 0 {
        return Err(LookupFailure {
            code: "metadata_too_large",
            reason: "Public npm metadata exceeds the bounded scan limit; no version inferred.",
        });
    }
    let value = parsed.map_err(|_| failure())?.0;
    if value.name != name {
        return Err(failure());
    }
    let latest = value.tags.and_then(|v| v.0.latest);
    if latest.as_ref().is_some_and(|v| {
        v.is_empty() || v.len() > NPM_MAX_VERSION_KEY_BYTES || v.chars().any(char::is_control)
    }) {
        return Err(failure());
    }
    Ok(Metadata {
        versions: value.versions,
        latest,
        source: Some("npm public registry".into()),
    })
}

#[cfg(test)]
fn parse_metadata(bytes: &[u8], name: &str) -> Option<Metadata> {
    parse_metadata_reader(bytes, name).ok()
}

/// Fixed HTTPS public Packagist metadata. Caller must separately authorize each
/// exact package and verify the recorded source/ref against the response.
/// No credentials, project URLs, redirects, proxy, or retries. A per-scan
/// budget bounds multiple permitted lookups, and unknown stays unknown.
pub struct PackagistRegistry {
    agent: Agent,
    deadline: std::cell::Cell<Option<std::time::Instant>>,
}
impl Default for PackagistRegistry {
    fn default() -> Self {
        let agent = Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(8)))
            .timeout_resolve(Some(Duration::from_secs(3)))
            .max_response_header_size(64 * 1024)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        Self {
            agent,
            deadline: std::cell::Cell::new(None),
        }
    }
}
impl PackagistRegistry {
    pub fn fetch(&self, name: &str) -> crate::composer::MetadataResult {
        let url = packagist_url(name).ok_or("Invalid Packagist package name")?;
        let now = std::time::Instant::now();
        let deadline = self.deadline.get().unwrap_or_else(|| {
            let end = now + Duration::from_secs(40);
            self.deadline.set(Some(end));
            end
        });
        if deadline.saturating_duration_since(now) < Duration::from_secs(8) {
            return Err("Packagist lookup budget reached; try a smaller approved selection");
        }
        let mut response = self
            .agent
            .get(url.as_str())
            .header("accept", "application/json")
            .call()
            .map_err(|_| "Packagist metadata unavailable")?;
        if response.status().as_u16() != 200 {
            return Err("Packagist metadata unavailable");
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "Packagist metadata unavailable")?;
        parse_packagist(&bytes, name).ok_or("Invalid Packagist metadata")
    }
}
fn packagist_url(name: &str) -> Option<url::Url> {
    if !crate::composer::package_name(name) {
        return None;
    }
    let (vendor, package) = name.split_once('/')?;
    let mut url = url::Url::parse("https://packagist.org/packages/").ok()?;
    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .push(vendor)
        .push(&format!("{package}.json"));
    Some(url)
}
fn parse_packagist(bytes: &[u8], name: &str) -> Option<Value> {
    if bytes.len() > LIMIT {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    (value.get("package")?.get("name")?.as_str() == Some(name)).then_some(value)
}

/// NuGet registration lookup; public listed versions only. Caller owns exact
/// package-ID consent. No credentials, arbitrary feed, redirects or package bytes.
pub struct NugetRegistry {
    agent: Agent,
    deadline: std::cell::Cell<Option<std::time::Instant>>,
    base: std::cell::RefCell<Option<url::Url>>,
}
impl Default for NugetRegistry {
    fn default() -> Self {
        let agent = Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(8)))
            .timeout_resolve(Some(Duration::from_secs(3)))
            .max_response_header_size(64 * 1024)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        Self {
            agent,
            deadline: std::cell::Cell::new(None),
            base: std::cell::RefCell::new(None),
        }
    }
}
fn nuget_url(raw: &str) -> Option<url::Url> {
    let url = url::Url::parse(raw).ok()?;
    (url.scheme() == "https"
        && url.host_str() == Some("api.nuget.org")
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && !url.path().contains('%'))
    .then_some(url)
}
fn nuget_base(index: &Value) -> Option<url::Url> {
    for r in index.get("resources")?.as_array()?.iter().take(512) {
        if r.get("@type").and_then(Value::as_str) == Some("RegistrationsBaseUrl/3.6.0") {
            let url = nuget_url(r.get("@id")?.as_str()?)?;
            if url.path().starts_with("/v3/registration") && url.path().ends_with('/') {
                return Some(url);
            }
        }
    }
    None
}
fn nuget_page_url(raw: &str, prefix: &url::Url) -> Option<url::Url> {
    let url = nuget_url(raw)?;
    (url.path().starts_with(prefix.path()) && url.path().ends_with(".json")).then_some(url)
}
/// nuget.org uses fragment IDs on inlined pages (e.g.
/// index.json#page/3.5.8/12.0.1-beta2). These are inert identifiers,
/// never HTTP request destinations. Only the exact package index can be
/// the base of such an ID. Fragment-free page links retain the old policy.
fn nuget_inline_page_id(raw: &str, prefix: &url::Url) -> Option<String> {
    if let Some((base, fragment)) = raw.split_once('#') {
        let base = nuget_url(base)?;
        if base != prefix.join("index.json").ok()? {
            return None;
        }
        let (lower, upper) = fragment.strip_prefix("page/")?.split_once('/')?;
        let version_token = |s: &str| {
            !s.is_empty()
                && s.len() <= 192
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        };
        if !version_token(lower) || !version_token(upper) {
            return None;
        }
        Some(format!("{base}#{fragment}"))
    } else {
        nuget_page_url(raw, prefix).map(|u| u.to_string())
    }
}

/// Validate index/page linkage, size, identity and full page coverage before
/// returning compact metadata. Never follow a URL outside the exact package.
fn nuget_registration(
    index: &Value,
    prefix: &url::Url,
    name: &str,
    get: &dyn Fn(&url::Url) -> crate::nuget::MetadataResult,
) -> crate::nuget::MetadataResult {
    let invalid = "Invalid or incomplete NuGet registration";
    let pages = index
        .get("items")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    if pages.is_empty()
        || pages.len() > 32
        || index.get("count").and_then(Value::as_u64) != Some(pages.len() as u64)
    {
        return Err(invalid);
    }
    let mut out = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for page in pages {
        let raw = page.get("@id").and_then(Value::as_str).ok_or(invalid)?;
        let external;
        let entries = if let Some(entries) = page.get("items") {
            let id = nuget_inline_page_id(raw, prefix).ok_or(invalid)?;
            if !seen.insert(id) {
                return Err(invalid);
            }
            entries.as_array().ok_or(invalid)?
        } else {
            let url = nuget_page_url(raw, prefix).ok_or(invalid)?;
            if !seen.insert(url.to_string()) {
                return Err(invalid);
            }
            external = get(&url)?;
            if external.get("@id").and_then(Value::as_str) != Some(url.as_str())
                || external.get("count") != page.get("count")
            {
                return Err(invalid);
            }
            external
                .get("items")
                .and_then(Value::as_array)
                .ok_or(invalid)?
        };
        if entries.is_empty()
            || entries.len() > 512
            || page.get("count").and_then(Value::as_u64) != Some(entries.len() as u64)
            || out.len() + entries.len() > 5000
        {
            return Err(invalid);
        }
        for leaf in entries {
            let item = leaf.get("catalogEntry").ok_or(invalid)?;
            let id = item.get("id").and_then(Value::as_str).ok_or(invalid)?;
            let version = item.get("version").and_then(Value::as_str).ok_or(invalid)?;
            let listed = item.get("listed").and_then(Value::as_bool).ok_or(invalid)?;
            if !id.eq_ignore_ascii_case(name) || version.len() > 192 {
                return Err(invalid);
            }
            out.push(serde_json::json!({"id":id,"version":version,"listed":listed}));
        }
    }
    Ok(serde_json::json!({"versions":out}))
}
fn read_nuget_body(reader: impl Read) -> crate::nuget::MetadataResult {
    // ureq's reader transparently decodes gzip before this bounded read.
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "NuGet registry unavailable")?;
    if bytes.len() > LIMIT {
        return Err("NuGet registry response too large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "Malformed NuGet registry response")
}
impl NugetRegistry {
    fn request(&self, url: &url::Url) -> crate::nuget::MetadataResult {
        let now = std::time::Instant::now();
        let end = self.deadline.get().unwrap_or_else(|| {
            let end = now + Duration::from_secs(40);
            self.deadline.set(Some(end));
            end
        });
        if end.saturating_duration_since(now) < Duration::from_secs(8) {
            return Err("NuGet lookup budget reached");
        }
        let mut response = self
            .agent
            .get(url.as_str())
            .header("accept", "application/json")
            .header("accept-encoding", "gzip, identity")
            .call()
            .map_err(|_| "NuGet registry unavailable")?;
        if response.status().as_u16() != 200 {
            return Err("NuGet registry unavailable");
        }
        read_nuget_body(response.body_mut().as_reader())
    }
    pub fn fetch(&self, name: &str) -> crate::nuget::MetadataResult {
        if !crate::nuget::package_name(name) || name != name.to_ascii_lowercase() {
            return Err("Invalid NuGet package ID");
        }
        if self.base.borrow().is_none() {
            let url =
                nuget_url("https://api.nuget.org/v3/index.json").ok_or("Invalid service index")?;
            let base = nuget_base(&self.request(&url)?)
                .ok_or("No supported public NuGet registration endpoint")?;
            *self.base.borrow_mut() = Some(base);
        }
        let base = self
            .base
            .borrow()
            .clone()
            .ok_or("NuGet registration endpoint unavailable")?;
        let prefix = base
            .join(&format!("{name}/"))
            .map_err(|_| "Invalid NuGet registry path")?;
        let index = prefix
            .join("index.json")
            .map_err(|_| "Invalid NuGet registry path")?;
        nuget_registration(&self.request(&index)?, &prefix, name, &|url| {
            self.request(url)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn berry_sources_fixed_origin_scope_and_raw_proof() {
        use sha2::{Digest, Sha512};
        use std::{fs, path::Path};
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let catalog: crate::upgrade_pnpm::Catalog = serde_json::from_slice(
            &fs::read(root.join("runtime-node-2026-12-24/proofs.json")).unwrap(),
        )
        .unwrap();
        let archives = root.join("archive-provenance-2026-12-24/berry/tarballs");
        let exact = vec![
            ("is-number".to_owned(), "6.0.0".to_owned()),
            ("escape-string-regexp".to_owned(), "4.0.0".to_owned()),
        ];
        let metadata =
            |n: &str, v: &str| -> crate::Result<Value> { Ok(catalog[&format!("{n}@{v}")].clone()) };
        let download = |u: &url::Url, limit| -> crate::Result<Vec<u8>> {
            assert_eq!(u.host_str(), Some("registry.npmjs.org"));
            let filename = u.path().rsplit('/').next().unwrap();
            read_berry_source(fs::File::open(archives.join(filename))?, limit)
        };
        let result = fetch_berry_sources_with(&exact, metadata, download).unwrap();
        assert_eq!(result.len(), exact.len());
        assert_eq!(
            result[&exact[0]].tarball(),
            fs::read(archives.join("is-number-6.0.0.tgz")).unwrap()
        );
        assert!(result[&exact[0]].proof().integrity.starts_with("sha512-"));
        let baseline = archives.parent().unwrap().join("baseline");
        let cache =
            fs::read(baseline.join("cache/is-number-npm-6.0.0-30881e83e6-5da4c68401.zip")).unwrap();
        let lock = fs::read_to_string(baseline.join("yarn.lock")).unwrap();
        let checksum = format!("10c0/{:x}", Sha512::digest(&cache));
        assert!(lock.contains(&format!("  checksum: {checksum}")));
        assert!(result[&exact[0]].verify_cache(&checksum, &cache).is_ok());
        assert!(result[&exact[1]].verify_cache(&checksum, &cache).is_err());
        let duplicate = vec![exact[0].clone(), exact[0].clone()];
        let invalid = vec![("is-number".to_owned(), "^6.0.0".to_owned())];
        for bad in [&duplicate, &invalid] {
            assert!(
                fetch_berry_sources_with(
                    bad,
                    |_, _| panic!("invalid scope must never fetch"),
                    |_, _| panic!("invalid scope must never fetch")
                )
                .is_err()
            );
        }
        assert_eq!(
            berry_source_url("@test/pkg", "1.2.3").unwrap().as_str(),
            "https://registry.npmjs.org/@test/pkg/-/pkg-1.2.3.tgz"
        );
        assert!(fetch_berry_sources_with(&exact, metadata, |_, _| Ok(vec![1, 2, 3])).is_err());
        assert!(
            fetch_berry_sources_with(
                &exact,
                |n, v| {
                    let mut m = metadata(n, v)?;
                    m["dist"]["tarball"] = "https://evil.invalid/p.tgz".into();
                    Ok(m)
                },
                |_, _| panic!("untrusted metadata must never fetch archive")
            )
            .is_err()
        );
        assert!(read_berry_source(&b"1234"[..], 3).is_err());
        assert!(read_berry_source(&b""[..], 3).is_err());
    }

    #[test]
    fn nuget_official_inlined_page_fragment_ids_never_fetched() {
        let prefix =
            nuget_url("https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/")
                .unwrap();
        let a = prefix.join("index.json#page/3.5.8/12.0.1-beta2").unwrap();
        let b = prefix.join("index.json#page/12.0.1/14.0.1-beta2").unwrap();
        let entry = |version: &str| serde_json::json!({"catalogEntry":{"id":"Newtonsoft.Json","version":version,"listed":true}});
        let index = serde_json::json!({"count":2,"items":[
            {"@id":a.as_str(),"count":1,"items":[entry("3.5.8")]},
            {"@id":b.as_str(),"count":2,"items":[entry("13.0.3"),entry("13.0.4")]}
        ]});
        let parsed = nuget_registration(&index, &prefix, "newtonsoft.json", &|_| {
            panic!("inlined page must never fetch")
        })
        .unwrap();
        assert_eq!(parsed["versions"].as_array().unwrap().len(), 3);
        assert_eq!(parsed["versions"][2]["version"], "13.0.4");
        for id in [
            "https://evil.invalid/v3/registration5-gz-semver2/newtonsoft.json/index.json#page/1.0.0/2.0.0",
            "https://api.nuget.org/v3/registration5-gz-semver2/different.json/index.json#page/1.0.0/2.0.0",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/page.json#page/1.0.0/2.0.0",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json#page/1.0.0/2.0.0/extra",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json#page/%2E%2E/2.0.0",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json?x=1#page/1.0.0/2.0.0",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json#bad/fragment",
        ] {
            let invalid = serde_json::json!({"count":1,"items":[{"@id":id,"count":1,"items":[entry("13.0.4")]}]});
            assert!(
                nuget_registration(&invalid, &prefix, "newtonsoft.json", &|_| panic!(
                    "unsafe page"
                ))
                .is_err(),
                "{id}"
            );
        }
        let missing = serde_json::json!({"count":1,"items":[{"@id":a.as_str(),"count":1}]});
        assert!(
            nuget_registration(&missing, &prefix, "newtonsoft.json", &|_| panic!(
                "fragment must never be fetched"
            ))
            .is_err()
        );
        let duplicate = serde_json::json!({"count":2,"items":[{"@id":a.as_str(),"count":1,"items":[entry("3.5.8")]},{"@id":a.as_str(),"count":1,"items":[entry("3.5.8")]}]});
        assert!(
            nuget_registration(&duplicate, &prefix, "newtonsoft.json", &|_| panic!(
                "duplicate"
            ))
            .is_err()
        );
    }
    #[test]
    fn nuget_registration_exact_id_and_pages() {
        let prefix =
            nuget_url("https://api.nuget.org/v3/registration-test/fixture.package/").unwrap();
        let page = prefix.join("page.json").unwrap();
        let entry = serde_json::json!({"catalogEntry":{"id":"Fixture.Package","version":"1.0.0","listed":true}});
        let index = serde_json::json!({"count":1,"items":[{"@id":page.as_str(),"count":1}]});
        let response = serde_json::json!({"@id":page.as_str(),"count":1,"items":[entry]});
        assert!(
            nuget_registration(&index, &prefix, "fixture.package", &|u| {
                assert_eq!(u, &page);
                Ok(response.clone())
            })
            .is_ok()
        );
        assert!(
            nuget_registration(&index, &prefix, "different", &|_| Ok(response.clone())).is_err()
        );
        let bad = serde_json::json!({"count":1,"items":[{"@id":"https://evil.invalid/page.json","count":1}]});
        assert!(
            nuget_registration(&bad, &prefix, "fixture.package", &|_| panic!(
                "unsafe fetch"
            ))
            .is_err()
        );
        let bad = serde_json::json!({"count":2,"items":[{"@id":page.as_str(),"count":1}]});
        assert!(
            nuget_registration(&bad, &prefix, "fixture.package", &|_| panic!(
                "incomplete pages"
            ))
            .is_err()
        );
    }
    #[test]
    fn fixed_origin() {
        let u = package_url("@test/package").unwrap();
        assert_eq!(u.host_str(), Some("registry.npmjs.org"));
        assert_eq!(u.path(), "/@test%2Fpackage");
        for s in ["../x", "https://wrong.invalid", "@x/../y", "a?b", "a#b"] {
            assert!(package_url(s).is_none());
        }
    }
    #[test]
    fn packagist_fixed_origin_and_exact_metadata_identity() {
        let u = packagist_url("fixture/example").unwrap();
        assert_eq!(
            u.as_str(),
            "https://packagist.org/packages/fixture/example.json"
        );
        for name in [
            "fixture/../example",
            "fixture/example?x",
            "https://wrong.invalid",
            "vendor/*",
            "vendor/name#bad",
        ] {
            assert!(packagist_url(name).is_none());
        }
        assert!(
            parse_packagist(
                br#"{"package":{"name":"fixture/example","versions":{}}}"#,
                "fixture/example"
            )
            .is_some()
        );
        assert!(
            parse_packagist(
                br#"{"package":{"name":"fixture/unrelated"}}"#,
                "fixture/example"
            )
            .is_none()
        );
    }
    #[test]
    fn metadata_parse_fails_closed() {
        assert!(
            parse_metadata(br#"{"name":"different","versions":{"1.0.0":{}}}"#, "test").is_none()
        );
        assert!(parse_metadata(br#"{"name":"test","versions":[]}"#, "test").is_none());
        let m = parse_metadata(
            br#"{"name":"test","versions":{"1.0.0":{},"2.0.0":{}},"dist-tags":{"latest":"2.0.0"}}"#,
            "test",
        )
        .unwrap();
        assert_eq!(m.versions, ["1.0.0", "2.0.0"]);
        assert_eq!(m.latest.as_deref(), Some("2.0.0"));
    }
    #[test]
    fn npm_large_packument_streams_version_keys_and_fails_closed() {
        use std::io::Write;
        let mut body = br#"{"name":"test","versions":{"1.0.0":{"unused":""#.to_vec();
        body.extend(std::iter::repeat_n(b'x', LIMIT + 1));
        body.extend_from_slice(br#""},"2.0.0":{}},"dist-tags":{"latest":"2.0.0"}}"#);
        assert!(body.len() > LIMIT);
        let metadata = parse_metadata(&body, "test").unwrap();
        assert_eq!(metadata.versions, ["1.0.0", "2.0.0"]);
        assert_eq!(metadata.latest.as_deref(), Some("2.0.0"));
        assert!(parse_metadata(&body[..body.len() - 1], "test").is_none());
        for malformed in [
            br#"{"name":"test","name":"test","versions":{}}"#.as_slice(),
            br#"{"name":"test","versions":{"1.0.0":{},"1.0.0":{}}}"#.as_slice(),
            br#"{"name":"test","versions":{},"versions":{}}"#.as_slice(),
            br#"{"name":"test","versions":{},"dist-tags":{"latest":"1.0.0","latest":"2.0.0"}}"#
                .as_slice(),
            br#"{"name":"test","versions":{}} garbage"#.as_slice(),
            br#"["test",{},null]"#.as_slice(),
            br#"{"name":"test","versions":{"1.0.0":false}}"#.as_slice(),
            br#"{"name":"test","versions":{},"dist-tags":["1.0.0"]}"#.as_slice(),
        ] {
            assert!(parse_metadata(malformed, "test").is_none());
        }
        let prefix = br#"{"name":"test","versions":{}}"#;
        let oversized = (&prefix[..]).chain(std::io::repeat(b' ').take(NPM_PACKUMENT_LIMIT));
        assert_eq!(
            parse_metadata_reader(oversized, "test").unwrap_err().code,
            "metadata_too_large"
        );
        let mut many = br#"{"name":"test","versions":{"#.to_vec();
        for i in 0..=NPM_MAX_VERSION_KEYS {
            if i > 0 {
                many.push(b',');
            }
            write!(&mut many, r#""1.0.{i}":{{}}"#).unwrap();
        }
        many.extend_from_slice(b"}}");
        assert!(parse_metadata(&many, "test").is_none());
    }
    #[test]
    #[ignore = "live public npm lookup; explicitly opt in"]
    fn live_public_package() {
        let m = PublicRegistry::default().fetch("is-number").unwrap();
        assert!(m.versions.iter().any(|v| v == "7.0.0"));
        assert!(m.latest.is_some());
    }
    #[test]
    #[ignore = "live public popular npm package lookup; explicitly opt in"]
    fn live_large_public_package() {
        let m = PublicRegistry::default().fetch("next").unwrap();
        assert!(m.versions.iter().any(|v| v == "16.5.2"));
        let latest = m.latest.as_ref().expect("Next latest tag");
        assert!(npm::stable(latest).is_some());
        assert!(m.versions.contains(latest));
    }
    #[test]
    #[ignore = "explicit public synthetic exact registry client, no proxy override"]
    fn live_synthetic_exact_release_client() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        let registry = PublicRegistry::default();
        for (name, version) in [
            ("is-number", "6.0.0"),
            ("is-number", "7.0.0"),
            ("escape-string-regexp", "4.0.0"),
        ] {
            let metadata = registry.fetch_exact_release(name, version).unwrap();
            assert_eq!(metadata["name"], name);
            assert_eq!(metadata["version"], version);
            assert!(
                metadata["dist"]["integrity"]
                    .as_str()
                    .unwrap()
                    .starts_with("sha512-")
            );
        }
    }
    fn loopback_nuget_body(body: Vec<u8>, encoding: &str) -> crate::nuget::MetadataResult {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
            time::Duration,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let encoding = encoding.to_owned();
        let worker = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            while request.len() < 4096 && !request.ends_with(b"\r\n\r\n") {
                let n = conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(header.as_bytes());
            let _ = conn.write_all(&body);
        });
        // Only the dedicated test agent permits loopback HTTP. The production
        // NuGet client stays HTTPS-only, no proxy, no redirects.
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .new_agent();
        let mut response = agent
            .get(format!("http://{address}/synthetic"))
            .call()
            .unwrap();
        let result = super::read_nuget_body(response.body_mut().as_reader());
        drop(response);
        worker.join().unwrap();
        result
    }
    #[test]
    fn nuget_gzip_decodes_and_caps_decompressed_bytes() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let gzip = STANDARD
            .decode("H4sIAAAAAAAC/6tWSs4vzStRsjLUUcosSc0tVrKKjq0FALe+ulYWAAAA")
            .unwrap();
        let value = loopback_nuget_body(gzip.clone(), "gzip").unwrap();
        assert_eq!(value["count"], 1);
        assert!(loopback_nuget_body(b"not gzip".to_vec(), "gzip").is_err());
        let truncated = gzip[..gzip.len() - 5].to_vec();
        assert!(loopback_nuget_body(truncated, "gzip").is_err());
        // One compressed member expands to 1 MiB. Concatenate nine legal
        // members to exceed the 8 MiB cap while remaining a tiny HTTP body.
        let large=STANDARD.decode("H4sIAAAAAAAC/+3BMQEAAADCoKzrX8IQvkABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHwGclbN1wAAEAA=").unwrap().repeat(9);
        assert_eq!(
            loopback_nuget_body(large, "gzip").unwrap_err(),
            "NuGet registry response too large"
        );
        assert_eq!(
            loopback_nuget_body(br#"{"count":1}"#.to_vec(), "identity").unwrap()["count"],
            1
        );
    }
}
