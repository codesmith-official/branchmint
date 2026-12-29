//! Dormant bounded HTTPS source provider for the distinct local-trust mode.
//! Compiled only in tests. No public portal route or production gate. Public metadata
//! authenticates endpoint identity; local source SHA pins bytes, NOT independent publisher proof.
use super::{
    local_profile::{self, LocalProfile, LocalSource},
    *,
};
use crate::{
    approval::now_ms,
    archive_proof,
    state::{COMPOSER_SOURCE_FIXTURE, Store},
};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig, TlsProvider},
};

const NAMES_LIMIT: usize = 8;
const RELEASE_LIMIT: usize = 12;
const EACH_LIMIT: usize = 8 * 1024 * 1024;
const META_TOTAL: usize = 16 * 1024 * 1024;
const ARCHIVE_TOTAL: usize = 24 * 1024 * 1024;
const CURATED_LIMIT: usize = 2 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(8);
const BATCH: Duration = Duration::from_secs(60);
const AGE_MS: u64 = 30 * 60 * 1000;
const MODE: &str = "local-composer-bounded-source-preview-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExactRelease {
    pub name: String,
    pub version: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    mode: String,
    profile: LocalProfile,
    exact: BTreeSet<ExactRelease>,
    issued_at_ms: u64,
    expires_at_ms: u64,
    reviewed_sha256: String,
    nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound: Option<SourceIntentBinding>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourceIntentBinding {
    intent_id: String,
    runtime: crate::upgrade::runner::RuntimeIdentity,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Identity {
    release: ExactRelease,
    source_url: String,
    dist_url: String,
    download_url: String,
    commit: String,
    root: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Asset {
    identity: Identity,
    bytes: usize,
    sha256: String,
    manifest_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Preview {
    mode: String,
    request_id: String,
    scope_sha256: String,
    metadata_sha256: BTreeMap<String, String>,
    catalogue_sha256: String,
    assets: Vec<Asset>,
    expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<String>,
}

// Private endpoint constructors; the transport receives an exact derived URL,
// never an arbitrary external response or user-configured repository.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Endpoint {
    Metadata(String),
    Zip(Identity),
}
impl Endpoint {
    fn url(&self) -> Result<url::Url> {
        match self {
            Self::Metadata(name) => crate::registry::packagist_url(name)
                .ok_or_else(|| "Invalid exact public metadata name".into()),
            Self::Zip(id) => {
                let checked =
                    canonical_identity(&id.release, &id.source_url, &id.dist_url, &id.commit)?;
                if checked != *id {
                    return Err("Unverified source endpoint identity".into());
                }
                Ok(url::Url::parse(&id.download_url)?)
            }
        }
    }
}
fn stable_exact(v: &str) -> bool {
    v.len() <= 32
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && upgrade_version(v).is_some()
}
fn exact_release(r: &ExactRelease) -> bool {
    composer::package_name(&r.name) && stable_exact(&r.version)
}
fn path_segment(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 100
        && x.as_bytes()[0].is_ascii_alphanumeric()
        && x.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
fn canonical_identity(
    release: &ExactRelease,
    source: &str,
    dist: &str,
    commit: &str,
) -> Result<Identity> {
    if !exact_release(release)
        || commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Unsupported exact stable public release/source reference".into());
    }
    let repo = source
        .strip_prefix("https://github.com/")
        .and_then(|p| p.strip_suffix(".git"))
        .ok_or("Canonical GitHub source URL required")?;
    let (owner, name) = repo
        .split_once('/')
        .ok_or("Canonical public GitHub repository required")?;
    if !path_segment(owner)
        || !path_segment(name)
        || dist != format!("https://api.github.com/repos/{repo}/zipball/{commit}")
    {
        return Err("Unapproved public archive destination".into());
    }
    Ok(Identity {
        release: release.clone(),
        source_url: source.into(),
        dist_url: dist.into(),
        download_url: format!("https://codeload.github.com/{repo}/legacy.zip/{commit}"),
        commit: commit.into(),
        root: format!("{owner}-{name}-{}", &commit[..7]),
    })
}
fn identity(r: &ExactRelease, meta: &Value) -> Result<Identity> {
    let source = meta
        .get("source")
        .and_then(Value::as_object)
        .ok_or("Missing exact source")?;
    let dist = meta
        .get("dist")
        .and_then(Value::as_object)
        .ok_or("Missing exact dist")?;
    if source
        .keys()
        .any(|k| !matches!(k.as_str(), "type" | "url" | "reference"))
        || dist
            .keys()
            .any(|k| !matches!(k.as_str(), "type" | "url" | "reference" | "shasum"))
        || source.get("type").and_then(Value::as_str) != Some("git")
        || dist.get("type").and_then(Value::as_str) != Some("zip")
        || source.get("reference") != dist.get("reference")
    {
        return Err("Unknown source fields or mismatched archive reference".into());
    }
    canonical_identity(
        r,
        source
            .get("url")
            .and_then(Value::as_str)
            .ok_or("Missing source URL")?,
        dist.get("url")
            .and_then(Value::as_str)
            .ok_or("Missing dist URL")?,
        source
            .get("reference")
            .and_then(Value::as_str)
            .ok_or("Missing commit")?,
    )
}

fn check_scope(
    profile: &LocalProfile,
    exact: &BTreeSet<ExactRelease>,
    pair: (&[u8], &[u8]),
) -> Result<()> {
    local_profile::profile_shape(profile)?;
    if exact.is_empty()
        || exact.len() > RELEASE_LIMIT
        || profile.approved_public_names.len() > NAMES_LIMIT
        || exact.iter().any(|r| !exact_release(r))
        || exact
            .iter()
            .map(|r| r.name.clone())
            .collect::<BTreeSet<_>>()
            != profile.approved_public_names
    {
        return Err("Exact reviewed public names/releases exceed scope or limits".into());
    }
    if scan::hash(pair.0) != profile.source_digests.manifest
        || Some(scan::hash(pair.1)) != profile.source_digests.lock
    {
        return Err("Reviewed committed pair changed".into());
    }
    let m = object(pair.0)?;
    supported_manifest(&m)?;
    let l = object(pair.1)?;
    for section in SECTIONS {
        for (dependency, _) in map(&m, section)?.into_iter().flatten() {
            if !composer::upgrade_platform(dependency)
                && !profile.approved_public_names.contains(dependency)
            {
                return Err("Manifest contains an unapproved public name".into());
            }
        }
    }
    let mut seen = BTreeSet::new();
    for section in LOCK_SECTIONS {
        for row in l[section].as_array().ok_or("Missing exact lock scope")? {
            let r = ExactRelease {
                name: row["name"].as_str().ok_or("Missing locked name")?.into(),
                version: row["version"]
                    .as_str()
                    .ok_or("Missing locked version")?
                    .into(),
            };
            if !exact.contains(&r) || !seen.insert(r.name.clone()) {
                return Err(
                    "Locked package absent from explicit public review or duplicate".into(),
                );
            }
            identity(&r, row)?; // Reject private/custom/VCS source before any outbound lookup.
            for category in SECTIONS {
                for (dependency, _) in map(row, category)?.into_iter().flatten() {
                    if !composer::upgrade_platform(dependency)
                        && !profile.approved_public_names.contains(dependency)
                    {
                        return Err("Locked metadata contains an unapproved name".into());
                    }
                }
            }
        }
    }
    for change in &profile.changes {
        if !exact.contains(&ExactRelease {
            name: change.name.clone(),
            version: change.target.clone(),
        }) {
            return Err("Selected target missing from exact reviewed public releases".into());
        }
    }
    Ok(())
}
fn current_pair(profile: &LocalProfile) -> Result<(Vec<u8>, Vec<u8>)> {
    committed_root(&profile.source, &profile.source_digests)
}
fn request_sha256(profile: &LocalProfile, exact: &BTreeSet<ExactRelease>) -> Result<String> {
    Ok(scan::hash(&serde_json::to_vec(&(
        MODE,
        profile,
        exact,
        "packagist.org/packages; codeload.github.com legacy.zip; no proxy/redirect/fallback",
    ))?))
}
pub(crate) fn lookup_phrase(
    profile: &LocalProfile,
    exact: &BTreeSet<ExactRelease>,
) -> Result<String> {
    Ok(format!(
        "FETCH PUBLIC COMPOSER {}",
        &request_sha256(profile, exact)?[..12]
    ))
}
pub(crate) fn approve_lookup(
    store: &Store,
    profile: LocalProfile,
    exact: BTreeSet<ExactRelease>,
    phrase: &str,
) -> Result<String> {
    let pair = current_pair(&profile)?;
    check_scope(&profile, &exact, (&pair.0, &pair.1))?;
    if phrase != lookup_phrase(&profile, &exact)? {
        return Err("Explicit exact public Composer lookup/download confirmation required".into());
    }
    let now = now_ms()?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| "Secure nonce unavailable")?;
    store.put(
        COMPOSER_SOURCE_FIXTURE,
        &Request {
            mode: MODE.into(),
            reviewed_sha256: request_sha256(&profile, &exact)?,
            profile,
            exact,
            issued_at_ms: now,
            expires_at_ms: now.checked_add(AGE_MS).ok_or("Expiry overflow")?,
            nonce: scan::hash(&nonce),
            bound: None,
        },
    )
}
// Derive whole exact locked graph + selected target natively, before any outbound call.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn bound_profile(
    store: &Store,
    intent_id: &str,
    runtime: &crate::upgrade::runner::RuntimeIdentity,
) -> Result<(LocalProfile, BTreeSet<ExactRelease>)> {
    use crate::upgrade::{Adapter, intent, runner};
    let plan = intent::fresh(store, intent_id, true)?;
    let stored: crate::approval::StoredScan = store.get(crate::state::SCANS, &plan.scan_id)?;
    let r = &stored.report;
    if plan.target.adapter() != Adapter::ComposerRoot
        || plan.changes.len() != 1
        || stored.local_npm_preview_scan
        || r.root_node
        || r.composer_reports.len() != 1
        || !r.nested_npm_reports.is_empty()
        || !r.nuget_reports.is_empty()
    {
        return Err("Only exact clean standalone root Composer report is eligible".into());
    }
    if runner::preview_for_intent(&plan)? != *runtime || runtime.adapter != Adapter::ComposerRoot {
        return Err("Reviewed Composer runtime changed".into());
    }
    let runtime_detail = runtime
        .composer_runtime
        .as_ref()
        .ok_or("Typed reviewed PHP runtime required")?;
    let profile = crate::project::select(store, &plan.project.id, Some(&plan.scope.branch))?.1;
    let (m, l) = committed_root(&plan.scope, &plan.source)?;
    let value = object(&l)?;
    let mut exact = BTreeSet::new();
    let mut names = BTreeSet::new();
    for section in LOCK_SECTIONS {
        for row in value[section]
            .as_array()
            .ok_or("Missing exact lock scope")?
        {
            let release = ExactRelease {
                name: row["name"].as_str().ok_or("Missing locked name")?.into(),
                version: row["version"]
                    .as_str()
                    .ok_or("Missing locked version")?
                    .into(),
            };
            if !names.insert(release.name.clone()) || !exact.insert(release) {
                return Err("Duplicate lock identity".into());
            }
        }
    }
    for change in &plan.changes {
        if !names.contains(&change.name) {
            return Err("Selected target absent from committed lock".into());
        }
        exact.insert(ExactRelease {
            name: change.name.clone(),
            version: change.target.clone(),
        });
    }
    if names
        .iter()
        .any(|name| !profile.public_composer_packages.contains(name))
    {
        return Err("Approve all exact public locked package names in project first".into());
    }
    let local = LocalProfile {
        source: plan.scope,
        source_digests: plan.source,
        runtime: local_profile::RuntimeProfile {
            php: local_profile::ReviewedFile {
                path: runtime.executable.clone(),
                sha256: runtime.executable_sha256.clone(),
            },
            phar: local_profile::ReviewedFile {
                path: runtime.entry.clone().ok_or("Missing PHAR")?,
                sha256: runtime.entry_sha256.clone().ok_or("Missing PHAR hash")?,
            },
            php_ini: None,
            php_version: runtime_detail.php_version().into(),
            composer_version: runtime.expected_version.clone(),
            runtime_inventory_sha256: runtime.fingerprint()?,
        },
        changes: plan.changes,
        approved_public_names: names,
        registry: "https://repo.packagist.org/".into(),
    };
    check_scope(&local, &exact, (&m, &l))?;
    Ok((local, exact))
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn review_bound(store: &Store, intent_id: &str, runtime_fingerprint: &str) -> Result<String> {
    let plan = crate::upgrade::intent::fresh(store, intent_id, true)?;
    let runtime = crate::upgrade::runner::preview_for_intent(&plan)?;
    if runtime.fingerprint()? != runtime_fingerprint {
        return Err("Exact reviewed runtime fingerprint required".into());
    }
    let (profile, exact) = bound_profile(store, intent_id, &runtime)?;
    let now = now_ms()?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| "Secure nonce unavailable")?;
    store.put(
        COMPOSER_SOURCE_FIXTURE,
        &Request {
            mode: MODE.into(),
            reviewed_sha256: request_sha256(&profile, &exact)?,
            profile,
            exact,
            issued_at_ms: now,
            expires_at_ms: now.checked_add(AGE_MS).ok_or("Expiry overflow")?,
            nonce: scan::hash(&nonce),
            bound: Some(SourceIntentBinding {
                intent_id: intent_id.into(),
                runtime,
            }),
        },
    )
}
fn verify_bound_request(store: &Store, r: &Request) -> Result<()> {
    if let Some(binding) = &r.bound {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if bound_profile(store, &binding.intent_id, &binding.runtime)?
                != (r.profile.clone(), r.exact.clone())
            {
                return Err("Signed source intent/profile changed".into());
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = (store, binding);
            return Err("Bound Composer source requires approved Linux fixture".into());
        }
    }
    Ok(())
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn require_source_branch(
    store: &Store,
    project_id: &str,
    branch: &str,
    intent_id: &str,
) -> Result<crate::upgrade::portal_flow::BranchLease> {
    let guard = crate::upgrade::portal_flow::BranchLease::acquire(store, project_id, branch)?;
    guard.require_intent(store, intent_id)?;
    let plan = crate::upgrade::intent::fresh(store, intent_id, true)?;
    if plan.project.id != project_id || plan.scope.branch != branch {
        return Err("Source intent branch differs".into());
    }
    Ok(guard)
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn portal_review(
    store: &Store,
    project_id: &str,
    branch: &str,
    intent_id: &str,
    runtime_fingerprint: &str,
) -> Result<Value> {
    let _guard = require_source_branch(store, project_id, branch, intent_id)?;
    let review_id = match store.named_get::<String>("composer-source-fixture-review", intent_id)? {
        Some((_, id)) => id,
        None => {
            let id = review_bound(store, intent_id, runtime_fingerprint)?;
            store.named_save("composer-source-fixture-review", intent_id, &id, None)?;
            id
        }
    };
    let req = bound_request_for(store, &review_id, intent_id)?;
    if req
        .bound
        .as_ref()
        .ok_or("Missing bound runtime")?
        .runtime
        .fingerprint()?
        != runtime_fingerprint
    {
        return Err("Runtime fingerprint differs from exact source review".into());
    }
    let status = if store
        .named_get::<String>("composer-source-fixture-status", &review_id)?
        .is_some()
    {
        "review_required"
    } else if store.composer_source_fixture_consumed(&review_id)? {
        "consumed_no_preview"
    } else {
        "not_started"
    };
    Ok(
        serde_json::json!({"reviewId":review_id,"intentId":intent_id,"runtimeFingerprint":runtime_fingerprint,"packages":req.exact,"lookupConfirmation":format!("FETCH PUBLIC COMPOSER {}",&review_id[..12]),"expiresAtMs":req.expires_at_ms,"registry":"https://repo.packagist.org/","sourcePolicy":"packagist.org and exact GitHub codeload only; no redirect or proxy","localTrustOnly":true,"status":status}),
    )
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn bound_request_for(store: &Store, review_id: &str, intent_id: &str) -> Result<Request> {
    if store
        .named_get::<String>("composer-source-fixture-review", intent_id)?
        .map(|(_, id)| id)
        .as_deref()
        != Some(review_id)
    {
        return Err("Source review differs from authoritative intent pointer".into());
    }
    let r = reopen_request(store, review_id, true)?;
    if r.bound.as_ref().is_none_or(|b| b.intent_id != intent_id) {
        return Err("Wrong signed source intent".into());
    }
    Ok(r)
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn portal_fetch_with(
    store: &Store,
    project_id: &str,
    branch: &str,
    intent_id: &str,
    review_id: &str,
    confirmation: &str,
    transport: &mut dyn Transport,
) -> Result<Value> {
    let _guard = require_source_branch(store, project_id, branch, intent_id)?;
    let _r = bound_request_for(store, review_id, intent_id)?;
    let a = acquire_checked(store, review_id, Some(confirmation), transport)?;
    let preview: Preview = store.get(COMPOSER_SOURCE_FIXTURE, &a.preview_id)?;
    if preview.request_id != review_id {
        return Err("Wrong signed preview request".into());
    }
    store.named_save(
        "composer-source-fixture-status",
        review_id,
        &a.preview_id,
        None,
    )?;
    preview_view(store, review_id, &a.preview_id)
}
// Internal prepare-only bridge: browser supplies only a signed preview ID and exact phrase.
// A caller must hold the authoritative branch lease before entering the prepare flow.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn verify_bound_source_for_prepare(
    store: &Store,
    intent_id: &str,
    preview_id: &str,
    runtime_fingerprint: &str,
    phrase: &str,
) -> Result<LocalProfile> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, preview_id)?;
    let r = bound_request_for(store, &p.request_id, intent_id)?;
    let b = r
        .bound
        .as_ref()
        .ok_or("Missing signed source-intent binding")?;
    if b.runtime.fingerprint()? != runtime_fingerprint
        || store
            .named_get::<String>("composer-source-fixture-status", &p.request_id)?
            .map(|(_, id)| id)
            .as_deref()
            != Some(preview_id)
        || phrase != format!("TRUST LOCAL COMPOSER SOURCE {}", &preview_id[..12])
        || store.composer_source_fixture_consumed(preview_id)?
    {
        return Err("Exact unconsumed bound source preview and explicit trust required".into());
    }
    let _verified = reopen_bound_preview(store, preview_id)?;
    Ok(r.profile)
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn approve_bound_source_for_prepare(
    store: &Store,
    intent_id: &str,
    preview_id: &str,
    runtime_fingerprint: &str,
    phrase: &str,
    cache_key: impl Fn(&str) -> Result<String>,
) -> Result<(LocalProfile, ReviewedBundle)> {
    let profile =
        verify_bound_source_for_prepare(store, intent_id, preview_id, runtime_fingerprint, phrase)?;
    let a = reopen_bound_preview(store, preview_id)?;
    let bundle = approve_preview(store, a, &profile, phrase, cache_key)?;
    Ok((profile, bundle))
}
fn preview_view(store: &Store, review_id: &str, id: &str) -> Result<Value> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, id)?;
    if p.request_id != review_id {
        return Err("Source preview status mismatch".into());
    }
    let _verified = reopen_bound_preview(store, id)?;
    Ok(
        serde_json::json!({"status":"review_required","reviewId":review_id,"previewId":id,"metadataSha256":p.metadata_sha256,"catalogueSha256":p.catalogue_sha256,"assets":p.assets,"sourceConfirmation":format!("TRUST LOCAL COMPOSER SOURCE {}",&id[..12]),"expiresAtMs":p.expires_at_ms,"localTrustOnly":true,"transport":p.transport}),
    )
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn portal_status(
    store: &Store,
    project_id: &str,
    branch: &str,
    intent_id: &str,
    review_id: &str,
) -> Result<Value> {
    let _guard = require_source_branch(store, project_id, branch, intent_id)?;
    let _r = bound_request_for(store, review_id, intent_id)?;
    if let Some((_, id)) = store.named_get::<String>("composer-source-fixture-status", review_id)? {
        return preview_view(store, review_id, &id);
    }
    Ok(
        serde_json::json!({"reviewId":review_id,"status":if store.composer_source_fixture_consumed(review_id)?{"consumed_no_preview"}else{"not_started"}}),
    )
}
fn reopen_request(store: &Store, id: &str, check_time: bool) -> Result<Request> {
    let r: Request = store.get(COMPOSER_SOURCE_FIXTURE, id)?;
    if r.mode != MODE
        || r.expires_at_ms.checked_sub(r.issued_at_ms) != Some(AGE_MS)
        || r.reviewed_sha256 != request_sha256(&r.profile, &r.exact)?
        || (check_time && !(r.issued_at_ms..r.expires_at_ms).contains(&now_ms()?))
    {
        return Err("Expired or invalid exact Composer source consent".into());
    }
    verify_bound_request(store, &r)?;
    let pair = current_pair(&r.profile)?;
    check_scope(&r.profile, &r.exact, (&pair.0, &pair.1))?;
    Ok(r)
}

struct Response {
    status: u16,
    location: bool,
    encoding: Option<String>,
    bytes: Vec<u8>,
}
trait Transport {
    fn kind(&self) -> &'static str;
    fn get(&mut self, endpoint: &Endpoint, limit: usize) -> Result<Response>;
}
struct Direct {
    agent: Agent,
}
impl Default for Direct {
    fn default() -> Self {
        Self {
            agent: Agent::config_builder()
                .https_only(true)
                .proxy(None)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_global(Some(TIMEOUT))
                .timeout_resolve(Some(Duration::from_secs(3)))
                .max_response_header_size(64 * 1024)
                .tls_config(
                    TlsConfig::builder()
                        .provider(TlsProvider::NativeTls)
                        .root_certs(RootCerts::PlatformVerifier)
                        .build(),
                )
                .build()
                .new_agent(),
        }
    }
}
impl Transport for Direct {
    fn kind(&self) -> &'static str {
        "direct-public-https-v1"
    }
    fn get(&mut self, endpoint: &Endpoint, limit: usize) -> Result<Response> {
        if limit > EACH_LIMIT {
            return Err("Public source body exceeds cap".into());
        }
        let url = endpoint.url()?;
        let mut res = self
            .agent
            .get(url.as_str())
            .header(
                "accept",
                if matches!(endpoint, Endpoint::Metadata(_)) {
                    "application/json"
                } else {
                    "application/zip, application/octet-stream"
                },
            )
            .header("accept-encoding", "identity")
            .call()
            .map_err(|_| "Approved public Composer endpoint unavailable")?;
        let status = res.status().as_u16();
        let location = res.headers().contains_key("location");
        let encoding = res
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap_or("invalid").to_owned());
        if status != 200 || location || encoding.as_deref().is_some_and(|v| v != "identity") {
            return Err("Unexpected public source status, redirect or content encoding".into());
        }
        if res.headers().get("content-length").is_some_and(|v| {
            v.to_str()
                .ok()
                .and_then(|x| x.parse::<usize>().ok())
                .is_none_or(|n| n > limit)
        }) {
            return Err("Public source exceeds declared body limit".into());
        }
        let mut bytes = Vec::new();
        res.body_mut()
            .as_reader()
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "Public Composer source read failed")?;
        Ok(Response {
            status,
            location,
            encoding,
            bytes,
        })
    }
}
fn response(
    t: &mut dyn Transport,
    endpoint: &Endpoint,
    deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>> {
    endpoint.url()?;
    if limit == 0
        || limit > EACH_LIMIT
        || deadline.saturating_duration_since(Instant::now()) < TIMEOUT
    {
        return Err("Approved Composer source aggregate budget reached".into());
    }
    let value = t.get(endpoint, limit)?;
    if value.status != 200
        || value.location
        || value.encoding.as_deref().is_some_and(|e| e != "identity")
        || value.bytes.is_empty()
        || value.bytes.len() > limit
        || Instant::now() > deadline
    {
        return Err("Public source status, redirect, encoding or body budget rejected".into());
    }
    Ok(value.bytes)
}

fn curated(
    exact: &BTreeSet<ExactRelease>,
    raw: &BTreeMap<String, Vec<u8>>,
) -> Result<FixtureCatalog> {
    let mut cat = FixtureCatalog::new();
    for name in exact
        .iter()
        .map(|r| r.name.as_str())
        .collect::<BTreeSet<_>>()
    {
        let data = raw.get(name).ok_or("Approved metadata missing")?;
        let parsed = object(data)?;
        let mut releases = serde_json::Map::new();
        for r in exact.iter().filter(|r| r.name == name) {
            let meta = upgrade_public_release(name, &r.version, &parsed)
                .ok_or("Exact stable public metadata missing")?;
            identity(r, meta)?;
            releases.insert(r.version.clone(), meta.clone());
        }
        cat.insert(
            name.to_owned(),
            serde_json::json!({"package":{"name":name,"versions":releases}}),
        );
    }
    if raw.keys().collect::<BTreeSet<_>>() != cat.keys().collect::<BTreeSet<_>>()
        || serde_json::to_vec(&cat)?.len() > CURATED_LIMIT
    {
        return Err("Unexpected or excessive exact metadata catalog".into());
    }
    Ok(cat)
}
fn planned_sources(
    request: &Request,
    raw: &BTreeMap<String, Vec<u8>>,
    pair: (&[u8], &[u8]),
) -> Result<(FixtureCatalog, Vec<Identity>)> {
    let cat = curated(&request.exact, raw)?;
    local_profile::review(&request.profile, pair.0, pair.1, &cat)?;
    let mut ids = Vec::new();
    for r in &request.exact {
        let meta = upgrade_public_release(&r.name, &r.version, &cat[&r.name])
            .ok_or("Exact approved metadata disappeared")?;
        let id = identity(r, meta)?;
        // Validate known executable/config fields and complete potential public
        // name scope before any source archive request. No SAT resolution here.
        let mut projected = meta.clone();
        projected
            .as_object_mut()
            .ok_or("Malformed release")?
            .retain(|k, _| {
                matches!(
                    k.as_str(),
                    "name"
                        | "version"
                        | "source"
                        | "dist"
                        | "type"
                        | "require"
                        | "require-dev"
                        | "autoload"
                        | "autoload-dev"
                        | "replace"
                        | "provide"
                        | "conflict"
                        | "extra"
                        | "published-time"
                        | "bin"
                        | "scripts"
                        | "target-dir"
                        | "include-path"
                )
            });
        verified_package(&r.name, &projected, &cat)?;
        for section in SECTIONS {
            for (d, _) in map(meta, section)?.into_iter().flatten() {
                if !composer::upgrade_platform(d)
                    && !request.profile.approved_public_names.contains(d)
                {
                    return Err("Exact approved release has an unreviewed dependency name".into());
                }
            }
        }
        ids.push(id);
    }
    Ok((cat, ids))
}
fn asset(id: Identity, bytes: &[u8]) -> Result<Asset> {
    let shape = archive_proof::reviewed_local_composer_zip(&id.commit, &id.root, bytes)?;
    Ok(Asset {
        identity: id,
        bytes: bytes.len(),
        sha256: scan::hash(bytes),
        manifest_sha256: scan::hash(&serde_json::to_vec(&shape)?),
    })
}
/// Ephemeral native-only acquisition. Signed descriptors are persisted; raw
/// bytes stay in this private object until the source profile is reviewed.
/// Production needs bounded private on-disk storage/reopen/expiry cleanup.
#[derive(Clone)]
struct Acquired {
    preview_id: String,
    raw: BTreeMap<String, Vec<u8>>,
    zips: BTreeMap<ExactRelease, Vec<u8>>,
}
fn acquire(store: &Store, request_id: &str, t: &mut dyn Transport) -> Result<Acquired> {
    acquire_checked(store, request_id, None, t)
}
fn acquire_checked(
    store: &Store,
    request_id: &str,
    confirmation: Option<&str>,
    t: &mut dyn Transport,
) -> Result<Acquired> {
    let r = reopen_request(store, request_id, true)?;
    if r.bound.is_some() != confirmation.is_some()
        || confirmation
            .is_some_and(|phrase| phrase != format!("FETCH PUBLIC COMPOSER {}", &request_id[..12]))
    {
        return Err("Explicit bound Composer source confirmation required".into());
    }
    // Consume exact public names before any network; failure is never retried.
    store.consume_composer_source_fixture(request_id)?;
    let deadline = Instant::now() + BATCH;
    let pair = current_pair(&r.profile)?;
    let mut raw = BTreeMap::new();
    let mut left = META_TOTAL;
    for name in &r.profile.approved_public_names {
        let data = response(
            t,
            &Endpoint::Metadata(name.clone()),
            deadline,
            left.min(EACH_LIMIT),
        )?;
        left -= data.len();
        raw.insert(name.clone(), data);
    }
    let (cat, ids) = planned_sources(&r, &raw, (&pair.0, &pair.1))?;
    let mut zips = BTreeMap::new();
    let mut assets = Vec::new();
    let mut left = ARCHIVE_TOTAL;
    for id in ids {
        let bytes = response(
            t,
            &Endpoint::Zip(id.clone()),
            deadline,
            left.min(EACH_LIMIT),
        )?;
        left -= bytes.len();
        assets.push(asset(id.clone(), &bytes)?);
        zips.insert(id.release, bytes);
    }
    let after = current_pair(&r.profile)?;
    if pair != after {
        return Err("Reviewed project changed during source acquisition".into());
    }
    let preview = Preview {
        mode: MODE.into(),
        request_id: request_id.into(),
        scope_sha256: r.reviewed_sha256,
        metadata_sha256: raw
            .iter()
            .map(|(n, b)| (n.clone(), scan::hash(b)))
            .collect(),
        catalogue_sha256: scan::hash(&serde_json::to_vec(&cat)?),
        assets,
        expires_at_ms: r.expires_at_ms,
        transport: r.bound.as_ref().map(|_| t.kind().to_owned()),
    };
    let preview_id = Store::prospective_id(COMPOSER_SOURCE_FIXTURE, &preview)?;
    if r.bound.is_some() {
        store.composer_source_data_directory(&preview_id, true)?;
        for bytes in raw.values().chain(zips.values()) {
            store.write_composer_source_blob(&preview_id, &scan::hash(bytes), bytes)?;
        }
    }
    if store.put(COMPOSER_SOURCE_FIXTURE, &preview)? != preview_id {
        return Err("Source preview identity mismatch".into());
    }
    Ok(Acquired {
        preview_id,
        raw,
        zips,
    })
}
fn reopen_bound_preview(store: &Store, id: &str) -> Result<Acquired> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, id)?;
    let r = reopen_request(store, &p.request_id, true)?;
    if r.bound.is_none()
        || p.mode != MODE
        || p.scope_sha256 != r.reviewed_sha256
        || p.expires_at_ms != r.expires_at_ms
        || p.assets.len() != r.exact.len()
        || p.metadata_sha256.len() != r.profile.approved_public_names.len()
    {
        return Err("Invalid bound Composer source preview".into());
    }
    store.verify_composer_source_fixture_consumed(&p.request_id)?;
    let mut raw = BTreeMap::new();
    let mut zips = BTreeMap::new();
    let mut meta_left = META_TOTAL;
    let mut zip_left = ARCHIVE_TOTAL;
    for (name, digest) in &p.metadata_sha256 {
        if !r.profile.approved_public_names.contains(name) {
            return Err("Unexpected metadata name".into());
        }
        let bytes = store.read_composer_source_blob(id, digest)?;
        meta_left = meta_left
            .checked_sub(bytes.len())
            .ok_or("Metadata aggregate exceeded")?;
        if bytes.is_empty() || bytes.len() > EACH_LIMIT {
            return Err("Metadata size exceeded".into());
        }
        raw.insert(name.clone(), bytes);
    }
    for a in &p.assets {
        if !r.exact.contains(&a.identity.release) {
            return Err("Unexpected archive identity".into());
        }
        let bytes = store.read_composer_source_blob(id, &a.sha256)?;
        zip_left = zip_left
            .checked_sub(bytes.len())
            .ok_or("Archive aggregate exceeded")?;
        if bytes.len() != a.bytes
            || bytes.is_empty()
            || bytes.len() > EACH_LIMIT
            || zips.insert(a.identity.release.clone(), bytes).is_some()
        {
            return Err("Archive shape differs".into());
        }
    }
    Ok(Acquired {
        preview_id: id.into(),
        raw,
        zips,
    })
}
#[derive(Debug)]
pub(crate) struct ReviewedBundle {
    pub preview_id: String,
    pub catalogue: FixtureCatalog,
    pub sources: Vec<LocalSource>,
    pub transport: Option<String>,
    zips: BTreeMap<ExactRelease, Vec<u8>>,
}
impl ReviewedBundle {
    pub fn archive(&self, name: &str, version: &str) -> Result<&[u8]> {
        self.zips
            .get(&ExactRelease {
                name: name.into(),
                version: version.into(),
            })
            .map(Vec::as_slice)
            .ok_or_else(|| "No pre-reviewed local cache archive".into())
    }
}
fn approve_preview(
    store: &Store,
    acquired: Acquired,
    profile: &LocalProfile,
    phrase: &str,
    cache_key: impl Fn(&str) -> Result<String>,
) -> Result<ReviewedBundle> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, &acquired.preview_id)?;
    if p.mode != MODE
        || phrase != format!("TRUST LOCAL COMPOSER SOURCE {}", &acquired.preview_id[..12])
        || now_ms()? >= p.expires_at_ms
    {
        return Err("Explicit unexpired local source bytes trust required".into());
    }
    store.verify_composer_source_fixture_consumed(&p.request_id)?;
    let r = reopen_request(store, &p.request_id, true)?;
    if r.profile != *profile
        || p.scope_sha256 != r.reviewed_sha256
        || p.expires_at_ms != r.expires_at_ms
    {
        return Err("Signed source profile changed".into());
    }
    let pair = current_pair(profile)?;
    if acquired
        .raw
        .iter()
        .map(|(n, b)| (n.clone(), scan::hash(b)))
        .collect::<BTreeMap<_, _>>()
        != p.metadata_sha256
    {
        return Err("Exact approved metadata changed".into());
    }
    let (cat, ids) = planned_sources(&r, &acquired.raw, (&pair.0, &pair.1))?;
    if scan::hash(&serde_json::to_vec(&cat)?) != p.catalogue_sha256
        || ids.len() != acquired.zips.len()
    {
        return Err("Reviewed catalogue or archive count changed".into());
    }
    let mut assets = Vec::new();
    for id in ids {
        let bytes = acquired
            .zips
            .get(&id.release)
            .ok_or("Reviewed archive missing")?;
        assets.push(asset(id, bytes)?);
    }
    if assets != p.assets {
        return Err("Approved local source bytes or identity changed".into());
    }
    // Consume source trust before the reviewed native runtime's cache-key
    // operation; malformed source data cannot launch even this static helper.
    store.consume_composer_source_fixture(&acquired.preview_id)?;
    let mut sources = Vec::new();
    for a in &assets {
        sources.push(LocalSource {
            name: a.identity.release.name.clone(),
            version: a.identity.release.version.clone(),
            source_url: a.identity.source_url.clone(),
            dist_url: a.identity.dist_url.clone(),
            reference: a.identity.commit.clone(),
            cache_key: cache_key(&a.identity.dist_url)?,
            archive_sha256: a.sha256.clone(),
        });
    }
    local_profile::review_sources(profile, &cat, &sources, (&pair.0, &pair.1))?;
    Ok(ReviewedBundle {
        preview_id: acquired.preview_id,
        catalogue: cat,
        sources,
        transport: p.transport,
        zips: acquired.zips,
    })
}

/// Reopen source-consent evidence independently of current worktree or runtime
/// so signed journal recovery remains possible. Prepare additionally checks
/// expiry; recovery/validation checks only the authenticated historic binding.
pub(crate) fn verify_reference(
    store: &Store,
    id: &str,
    profile: &LocalProfile,
    catalogue_sha256: &str,
    sources: &[LocalSource],
    check_time: bool,
) -> Result<()> {
    verify_reference_inner(
        store,
        id,
        profile,
        catalogue_sha256,
        sources,
        check_time,
        None,
    )
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn verify_bound_reference(
    store: &Store,
    id: &str,
    profile: &LocalProfile,
    catalogue_sha256: &str,
    sources: &[LocalSource],
    binding: &crate::upgrade::intent::IntentBinding,
    fingerprint: &str,
    phrase: &str,
) -> Result<()> {
    if phrase
        != format!(
            "TRUST LOCAL COMPOSER SOURCE {}",
            id.get(..12).ok_or("Invalid preview id")?
        )
    {
        return Err("Bound source trust phrase differs".into());
    }
    verify_reference_inner(
        store,
        id,
        profile,
        catalogue_sha256,
        sources,
        false,
        Some((&binding.intent_id, fingerprint)),
    )
}
pub(crate) fn verify_transport_reference(store: &Store, id: &str, expected: &str) -> Result<()> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, id)?;
    if !matches!(
        expected,
        "direct-public-https-v1" | "captured-public-fixture-v1"
    ) || p.transport.as_deref() != Some(expected)
    {
        return Err("Signed source acquisition transport differs".into());
    }
    Ok(())
}
fn verify_reference_inner(
    store: &Store,
    id: &str,
    profile: &LocalProfile,
    catalogue_sha256: &str,
    sources: &[LocalSource],
    check_time: bool,
    bound: Option<(&str, &str)>,
) -> Result<()> {
    let p: Preview = store.get(COMPOSER_SOURCE_FIXTURE, id)?;
    let r: Request = store.get(COMPOSER_SOURCE_FIXTURE, &p.request_id)?;
    store.verify_composer_source_fixture_consumed(id)?;
    store.verify_composer_source_fixture_consumed(&p.request_id)?;
    match (&r.bound, bound) {
        (None, None) => {}
        (Some(actual), Some((intent_id, fp)))
            if actual.intent_id == intent_id
                && actual.runtime.fingerprint()? == fp
                && profile.runtime.runtime_inventory_sha256 == fp => {}
        _ => return Err("Strict legacy and bound source references cannot be mixed".into()),
    }

    if p.mode != MODE
        || r.mode != MODE
        || r.profile != *profile
        || r.reviewed_sha256 != request_sha256(profile, &r.exact)?
        || p.scope_sha256 != r.reviewed_sha256
        || p.expires_at_ms != r.expires_at_ms
        || r.expires_at_ms.checked_sub(r.issued_at_ms) != Some(AGE_MS)
        || p.catalogue_sha256 != catalogue_sha256
        || p.assets.len() != sources.len()
        || p.assets.len() != r.exact.len()
        || (check_time && !(r.issued_at_ms..r.expires_at_ms).contains(&now_ms()?))
    {
        return Err("Signed local source reference differs from reviewed profile".into());
    }
    for a in &p.assets {
        let source = sources
            .iter()
            .find(|s| s.name == a.identity.release.name && s.version == a.identity.release.version)
            .ok_or("Signed local source absent")?;
        if source.source_url != a.identity.source_url
            || source.dist_url != a.identity.dist_url
            || source.reference != a.identity.commit
            || source.archive_sha256 != a.sha256
            || !r.exact.contains(&a.identity.release)
        {
            return Err("Signed local source identity or ZIP hash differs".into());
        }
    }
    Ok(())
}

pub(crate) fn ci_guard() -> Result<()> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || std::env::var("BRANCHMINT_APPROVED_PUBLIC_COMPOSER_CI").as_deref() != Ok("1")
        || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
        || std::env::var("RUNNER_OS").as_deref() != Ok("Linux")
        || std::env::var("RUNNER_ARCH").as_deref() != Ok("X64")
        || std::env::var("GITHUB_RUN_ATTEMPT").as_deref() != Ok("1")
        || std::env::var("GITHUB_RUN_ID")
            .ok()
            .is_none_or(|id| id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()))
        || std::env::var("GITHUB_SHA").ok().is_none_or(|sha| {
            sha.len() != 40
                || !sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        || std::env::var("GITHUB_REPOSITORY").as_deref() != Ok("codesmith-official/branchmint")
        || std::env::var("GITHUB_REPOSITORY_ID").as_deref() != Ok("1509762258")
        || std::env::var("GITHUB_REF").as_deref()
            != Ok("refs/heads/release/composer-local-candidate")
    {
        return Err("Exact explicitly authorized public synthetic CI only".into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use local_profile::{ReviewedFile, RuntimeProfile};
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    const LOG300: &str = "fe5ea303b0887d5caefd3d431c3e61ad47037001";
    const LOG302: &str = "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3";
    const CONTAINER: &str = "c71ecc56dfe541dbd90c5360474fbc405f8d5963";
    fn fixture_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }
    fn fixture() -> (
        tempfile::TempDir,
        Store,
        LocalProfile,
        BTreeSet<ExactRelease>,
    ) {
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("project");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Synthetic"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let fixture = fixture_dir().join("runtime-composer-2.11.4");
        let m = fs::read(fixture.join("baseline-composer.json")).unwrap();
        let l = fs::read(fixture.join("baseline-composer.lock")).unwrap();
        fs::write(repo.join("composer.json"), &m).unwrap();
        fs::write(repo.join("composer.lock"), &l).unwrap();
        repository::git(&repo, &["add", "composer.json", "composer.lock"]).unwrap();
        repository::git(&repo, &["commit", "-m", "Synthetic exact source review"]).unwrap();
        // Descriptor never runs a runtime in the provider-only tests.
        let rf = |n: &str| ReviewedFile {
            path: t.path().join(n),
            sha256: "a".repeat(64),
        };
        let profile = LocalProfile {
            source: repository::scope(&repo, "main").unwrap(),
            source_digests: Digests {
                manifest: scan::hash(&m),
                lock: Some(scan::hash(&l)),
            },
            runtime: RuntimeProfile {
                php: rf("php"),
                phar: rf("composer.phar"),
                php_ini: None,
                php_version: "8.4.29".into(),
                composer_version: "2.11.4".into(),
                runtime_inventory_sha256: "b".repeat(64),
            },
            changes: vec![Change {
                id: "composer:.:require:psr/log".into(),
                category: "require".into(),
                name: "psr/log".into(),
                from: "3.0.0".into(),
                declared: "3.0.0".into(),
                target: "3.0.2".into(),
                update_type: "patch".into(),
            }],
            approved_public_names: ["psr/log".into(), "psr/container".into()]
                .into_iter()
                .collect(),
            registry: "https://repo.packagist.org/".into(),
        };
        let exact = [
            ("psr/log", "3.0.0"),
            ("psr/log", "3.0.2"),
            ("psr/container", "2.0.2"),
        ]
        .into_iter()
        .map(|(n, v)| ExactRelease {
            name: n.into(),
            version: v.into(),
        })
        .collect();
        let s = Store::new(&t.path().join("state")).unwrap();
        (t, s, profile, exact)
    }
    fn source_lookup(s: &Store, p: &LocalProfile, exact: &BTreeSet<ExactRelease>) -> String {
        approve_lookup(
            s,
            p.clone(),
            exact.clone(),
            &lookup_phrase(p, exact).unwrap(),
        )
        .unwrap()
    }
    fn cache_key(url: &str) -> Result<String> {
        // Captured exact native Composer cache naming, not an application
        // resolver or integrity primitive. Real runtime computes SHA1 of dist URL.
        for (sha, key) in [
            (LOG300, "4109d4b3f74b78a13cb175029bcb2384f59f0a52"),
            (LOG302, "2961e31604f4f4de116b458f772c4aa21861c5b4"),
            (CONTAINER, "a0a43e15cb16e3ab95a991e1bffc813474b15cdf"),
        ] {
            if url.ends_with(sha) {
                return Ok(key.into());
            }
        }
        Err("Unknown test cache key".into())
    }
    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Redirect,
        Location,
        Encoding,
        Empty,
        Oversize,
        Duplicate,
        UnexpectedName,
        Host,
        MissingExact,
        UnknownDependency,
        ZipTamper,
    }
    struct Captured {
        fault: Fault,
        calls: Vec<String>,
        meta: FixtureCatalog,
    }
    impl Captured {
        fn new(fault: Fault) -> Self {
            let meta = serde_json::from_slice(
                &fs::read(fixture_dir().join("runtime-composer-2.11.4/proofs.json")).unwrap(),
            )
            .unwrap();
            Self {
                fault,
                calls: vec![],
                meta,
            }
        }
    }
    impl Transport for Captured {
        fn kind(&self) -> &'static str {
            "captured-public-fixture-v1"
        }
        fn get(&mut self, e: &Endpoint, limit: usize) -> Result<Response> {
            self.calls.push(e.url()?.to_string());
            let bytes = match e {
                Endpoint::Metadata(n) => {
                    let mut v = self.meta[n].clone();
                    if n == "psr/log" {
                        match self.fault {
                            Fault::Duplicate => {
                                return Ok(Response {
                                    status: 200,
                                    location: false,
                                    encoding: None,
                                    bytes: br#"{"package":{},"package":{}}"#.to_vec(),
                                });
                            }
                            Fault::UnexpectedName => {
                                v["package"]["name"] = serde_json::json!("fixture/private")
                            }
                            Fault::Host => {
                                v["package"]["versions"]["3.0.2"]["dist"]["url"] =
                                    serde_json::json!("https://unexpected.invalid/zip")
                            }
                            Fault::MissingExact => {
                                v["package"]["versions"]
                                    .as_object_mut()
                                    .unwrap()
                                    .remove("3.0.2");
                            }
                            Fault::UnknownDependency => {
                                v["package"]["versions"]["3.0.2"]["require"]["fixture/private"] =
                                    serde_json::json!("1.0.0");
                            }
                            _ => {}
                        }
                    }
                    serde_json::to_vec(&v)?
                }
                Endpoint::Zip(id) => {
                    let n = match id.commit.as_str() {
                        LOG300 => "log-300",
                        LOG302 => "log-302",
                        CONTAINER => "container-202",
                        _ => return Err("Unexpected archive request".into()),
                    };
                    let mut b = fs::read(
                        fixture_dir()
                            .join("ap/composer/archives")
                            .join(format!("{n}.official.zip")),
                    )?;
                    if matches!(self.fault, Fault::ZipTamper) {
                        b.push(0);
                    };
                    b
                }
            };
            let mut r = Response {
                status: 200,
                location: false,
                encoding: None,
                bytes,
            };
            if self.calls.len() == 1 {
                match self.fault {
                    Fault::Redirect => r.status = 302,
                    Fault::Location => r.location = true,
                    Fault::Encoding => r.encoding = Some("gzip".into()),
                    Fault::Empty => r.bytes.clear(),
                    Fault::Oversize => r.bytes.resize(limit + 1, 0),
                    _ => {}
                }
            }
            Ok(r)
        }
    }
    pub(crate) fn fixture_bundle(
        store: &Store,
        profile: &LocalProfile,
        direct_ci: bool,
    ) -> Result<ReviewedBundle> {
        let exact = [
            ("psr/log", "3.0.0"),
            ("psr/log", "3.0.2"),
            ("psr/container", "2.0.2"),
        ]
        .into_iter()
        .map(|(n, v)| ExactRelease {
            name: n.into(),
            version: v.into(),
        })
        .collect::<BTreeSet<_>>();
        if direct_ci {
            ci_guard()?;
        }
        let id = approve_lookup(
            store,
            profile.clone(),
            exact.clone(),
            &lookup_phrase(profile, &exact)?,
        )?;
        let a = if direct_ci {
            acquire(store, &id, &mut Direct::default())?
        } else {
            acquire(store, &id, &mut Captured::new(Fault::None))?
        };
        let phrase = format!("TRUST LOCAL COMPOSER SOURCE {}", &a.preview_id[..12]);
        approve_preview(store, a, profile, &phrase, cache_key)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn portal_fetch_direct_ci(
        store: &Store,
        project_id: &str,
        branch: &str,
        intent_id: &str,
        review_id: &str,
        confirmation: &str,
    ) -> Result<Value> {
        ci_guard()?;
        portal_fetch_with(
            store,
            project_id,
            branch,
            intent_id,
            review_id,
            confirmation,
            &mut Direct::default(),
        )
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn portal_fetch_captured(
        store: &Store,
        project_id: &str,
        branch: &str,
        intent_id: &str,
        review_id: &str,
        confirmation: &str,
    ) -> Result<Value> {
        portal_fetch_with(
            store,
            project_id,
            branch,
            intent_id,
            review_id,
            confirmation,
            &mut Captured::new(Fault::None),
        )
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn bound_fixture_setup() -> (tempfile::TempDir, Store, String, String) {
        use crate::{
            approval::Selection,
            scan::{Lookup, ScanLookups},
            upgrade::{Adapter, portal_flow::BranchLease, runner},
        };
        let (t, s, p, _) = fixture();
        fs::write(
            p.source.repo.join("unrelated.txt"),
            b"synthetic untouched\n",
        )
        .unwrap();
        repository::git(&p.source.repo, &["add", "unrelated.txt"]).unwrap();
        repository::git(
            &p.source.repo,
            &["commit", "-m", "Preserve unrelated tracked fixture"],
        )
        .unwrap();
        let cat = Captured::new(Fault::None).meta;
        let (binding, _) = crate::project::save(
            &s,
            crate::project::Input {
                id: "psrfixture".into(),
                name: "Composer synthetic".into(),
                repo: p.source.repo.clone(),
                default_branch: "main".into(),
                branches: vec!["main".into()],
                public_npm: false,
                allowed_scopes: vec![],
                public_composer_packages: vec!["psr/log".into(), "psr/container".into()],
                public_yarn_packages: vec![],
                public_bun_packages: vec![],
                public_nuget_packages: vec![],
                public_nested_npm: false,
                notifications: None,
            },
            false,
            "REGISTER PROJECT psrfixture",
        )
        .unwrap();
        let mut report = scan::scan_with_lookups(
            &p.source.repo,
            "main",
            false,
            ScanLookups {
                root: Lookup::None,
                composer: composer::Lookup::Fixture(&cat),
                nested: Lookup::None,
                yarn: Lookup::None,
                bun: Lookup::None,
                nuget: crate::nuget::Lookup::None,
            },
        )
        .unwrap();
        report.project = Some(binding);
        let (scan_id, _) = crate::approval::store_report(&s, report).unwrap();
        let saved: crate::approval::StoredScan = s.get(crate::state::SCANS, &scan_id).unwrap();
        let scope =
            crate::upgrade::portal_flow::composer_report_scope(&s, &scan_id, &saved.report, true)
                .unwrap();
        assert_eq!(saved.report.ecosystem, "composer");
        assert!(!saved.report.root_node);
        assert_eq!(scope["scopeValid"], true);
        assert_eq!(scope["eligible"], false);
        assert_eq!(scope["adapter"], "composerRoot");
        assert_eq!(scope["platform"], "linux");
        assert_eq!(scope["expectedVersion"], "2.11.4");
        assert_eq!(scope["lockKind"], "composer-lock");
        assert!(scope["packageManager"].is_null());
        assert_eq!(scope["manifestPath"], "composer.json");
        assert_eq!(scope["lockPath"], "composer.lock");
        assert_eq!(
            crate::upgrade::portal_flow::composer_report_scope(&s, &scan_id, &saved.report, false)
                .unwrap()["scopeValid"],
            false
        );

        let guard = BranchLease::acquire(&s, "psrfixture", "main").unwrap();
        let (id, plan) = guard
            .record_draft(
                &s,
                &scan_id,
                Adapter::ComposerRoot,
                &[Selection {
                    id: "composer:.:require:psr/log".into(),
                    target: Some("3.0.2".into()),
                }],
            )
            .unwrap();
        drop(guard);
        let runtime = runner::composer_runtime_linux::with_bound_runtime_fixture(|| {
            runner::preview_for_intent(&plan)
        })
        .unwrap();
        if ci_guard().is_ok() {
            let value = serde_json::to_value(&runtime).unwrap();
            assert_eq!(value["composerRuntime"]["phpVersion"], "8.5.4");
            assert_eq!(value["composerRuntime"]["phpApiAbi"], "20250925");
            assert_eq!(value["composerRuntime"]["loader"]["mode"], "trustedSystem");
            assert_eq!(
                value["composerRuntime"]["extensions"]
                    .as_array()
                    .unwrap()
                    .len(),
                13
            );
            assert_eq!(runtime.executable, PathBuf::from("/usr/bin/php8.5"));
        }
        let fingerprint = runtime.fingerprint().unwrap();
        (t, s, id, fingerprint)
    }
    #[test]
    #[ignore = "exact approved synthetic runtime and captured public fixture; no network"]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn actual_bound_source_intent_persistence_replay_tamper() {
        let (t, s, id, fp) = bound_fixture_setup();
        crate::upgrade::runner::composer_runtime_linux::with_bound_runtime_fixture(|| {
            assert!(portal_review(&s, "psrfixture", "wrong", &id, &fp).is_err());
            assert!(portal_review(&s, "psrfixture", "main", &id, &"0".repeat(64)).is_err());
            let review = portal_review(&s, "psrfixture", "main", &id, &fp).unwrap();
            let rid = review["reviewId"].as_str().unwrap();
            let phrase = review["lookupConfirmation"].as_str().unwrap();
            assert_eq!(review["packages"].as_array().unwrap().len(), 3);
            assert_eq!(
                portal_status(&s, "psrfixture", "main", &id, rid).unwrap()["status"],
                "not_started"
            );
            let mut provider = Captured::new(Fault::None);
            assert!(
                portal_fetch_with(&s, "psrfixture", "main", &id, rid, "YES", &mut provider)
                    .is_err()
            );
            assert!(
                portal_fetch_with(
                    &s,
                    "psrfixture",
                    "main",
                    &"0".repeat(64),
                    rid,
                    phrase,
                    &mut provider
                )
                .is_err()
            );
            assert!(provider.calls.is_empty());
            let view = portal_fetch_with(&s, "psrfixture", "main", &id, rid, phrase, &mut provider)
                .unwrap();
            assert_eq!(provider.calls.len(), 5);
            let preview = view["previewId"].as_str().unwrap();
            assert!(
                portal_fetch_with(&s, "psrfixture", "main", &id, rid, phrase, &mut provider)
                    .is_err()
            );
            assert_eq!(provider.calls.len(), 5);
            let reopened = Store::new(&t.path().join("state")).unwrap();
            assert_eq!(
                portal_status(&reopened, "psrfixture", "main", &id, rid).unwrap(),
                view
            );
            let a = reopen_bound_preview(&reopened, preview).unwrap();
            let req: Request = reopened.get(COMPOSER_SOURCE_FIXTURE, rid).unwrap();
            let b = approve_preview(
                &reopened,
                a,
                &req.profile,
                view["sourceConfirmation"].as_str().unwrap(),
                cache_key,
            )
            .unwrap();
            assert_eq!(b.sources.len(), 3);
            assert!(
                approve_preview(
                    &reopened,
                    reopen_bound_preview(&reopened, preview).unwrap(),
                    &req.profile,
                    view["sourceConfirmation"].as_str().unwrap(),
                    cache_key
                )
                .is_err()
            );
            let digest = b.sources[0].archive_sha256.clone();
            let path = reopened
                .composer_source_data_directory(preview, false)
                .unwrap()
                .join(digest);
            fs::write(path, b"tampered").unwrap();
            assert!(portal_status(&reopened, "psrfixture", "main", &id, rid).is_err());
            println!(
                "PASS signed exact intent/runtime/project and full source closure; wrong phrase/scope/fingerprint zero requests, one-use fetch and trust, persistent reopen, ZIP tamper fails"
            );
        });
    }
    #[test]
    fn exact_captured_provider_signed_preview_and_replay() {
        let (_t, s, p, exact) = fixture();
        assert!(approve_lookup(&s, p.clone(), exact.clone(), "YES").is_err());
        let id = source_lookup(&s, &p, &exact);
        let mut provider = Captured::new(Fault::None);
        let a = acquire(&s, &id, &mut provider).unwrap();
        assert_eq!(provider.calls.len(), 5);
        assert_eq!(
            provider.calls[..2],
            [
                "https://packagist.org/packages/psr/container.json",
                "https://packagist.org/packages/psr/log.json"
            ]
        );
        assert_eq!(
            provider.calls[2..],
            [
                format!("https://codeload.github.com/php-fig/container/legacy.zip/{CONTAINER}"),
                format!("https://codeload.github.com/php-fig/log/legacy.zip/{LOG300}"),
                format!("https://codeload.github.com/php-fig/log/legacy.zip/{LOG302}")
            ]
        );
        assert!(acquire(&s, &id, &mut provider).is_err());
        assert_eq!(provider.calls.len(), 5);
        let phrase = format!("TRUST LOCAL COMPOSER SOURCE {}", &a.preview_id[..12]);
        assert!(approve_preview(&s, a.clone(), &p, "YES", cache_key).is_err());
        let mut bad = a.clone();
        bad.raw.get_mut("psr/log").unwrap().push(b' ');
        assert!(
            approve_preview(&s, bad, &p, &phrase, |_| panic!(
                "tampered metadata invoked runtime"
            ))
            .is_err()
        );
        let mut bad = a.clone();
        bad.zips.values_mut().next().unwrap().push(0);
        assert!(
            approve_preview(&s, bad, &p, &phrase, |_| panic!(
                "tampered ZIP invoked runtime"
            ))
            .is_err()
        );
        let mut bad = p.clone();
        bad.runtime.php.sha256 = "c".repeat(64);
        assert!(
            approve_preview(&s, a.clone(), &bad, &phrase, |_| panic!(
                "changed runtime invoked"
            ))
            .is_err()
        );
        let b = approve_preview(&s, a.clone(), &p, &phrase, cache_key).unwrap();
        assert_eq!(b.sources.len(), 3);
        assert_eq!(b.catalogue.len(), 2);
        for src in &b.sources {
            assert_eq!(
                scan::hash(b.archive(&src.name, &src.version).unwrap()),
                src.archive_sha256
            );
        }
        assert!(b.archive("fixture/private", "1.0.0").is_err());
        let cat_sha = scan::hash(&serde_json::to_vec(&b.catalogue).unwrap());
        verify_reference(&s, &b.preview_id, &p, &cat_sha, &b.sources, true).unwrap();
        let mut bad = b.sources.clone();
        bad[0].archive_sha256 = "0".repeat(64);
        assert!(verify_reference(&s, &b.preview_id, &p, &cat_sha, &bad, false).is_err());
        assert!(
            verify_reference(&s, &b.preview_id, &p, &"0".repeat(64), &b.sources, false).is_err()
        );
        assert!(
            approve_preview(&s, a.clone(), &p, &phrase, |_| panic!(
                "replay invoked runtime"
            ))
            .is_err()
        );
        fs::write(p.source.repo.join("composer.json"), b"{}\n").unwrap();
        // Historic signed recovery read does not require current source/runtime.
        verify_reference(&s, &b.preview_id, &p, &cat_sha, &b.sources, false).unwrap();

        assert!(approve_preview(&s, a, &p, &phrase, |_| panic!("replay invoked runtime")).is_err());
    }
    #[test]
    fn reject_bad_responses_before_unapproved_archive_request() {
        let (_t, s, p, exact) = fixture();
        for fault in [
            Fault::Redirect,
            Fault::Location,
            Fault::Encoding,
            Fault::Empty,
            Fault::Oversize,
            Fault::Duplicate,
            Fault::UnexpectedName,
            Fault::Host,
            Fault::MissingExact,
            Fault::UnknownDependency,
            Fault::ZipTamper,
        ] {
            let id = source_lookup(&s, &p, &exact);
            let mut provider = Captured::new(fault);
            assert!(acquire(&s, &id, &mut provider).is_err());
            if !matches!(fault, Fault::ZipTamper) {
                assert!(
                    provider.calls.len() <= 2
                        && provider
                            .calls
                            .iter()
                            .all(|u| u.starts_with("https://packagist.org/packages/"))
                );
            }
            let count = provider.calls.len();
            assert!(acquire(&s, &id, &mut provider).is_err());
            assert_eq!(provider.calls.len(), count);
        }
        let id = source_lookup(&s, &p, &exact);
        let mut expired: Request = s.get(COMPOSER_SOURCE_FIXTURE, &id).unwrap();
        expired.issued_at_ms = now_ms().unwrap() - AGE_MS - 1000;
        expired.expires_at_ms = expired.issued_at_ms + AGE_MS;
        let expired_id = s.put(COMPOSER_SOURCE_FIXTURE, &expired).unwrap();
        let mut no = Captured::new(Fault::None);
        assert!(acquire(&s, &expired_id, &mut no).is_err());
        assert!(no.calls.is_empty());
        let mut extra = exact.clone();
        extra.insert(ExactRelease {
            name: "fixture/private".into(),
            version: "1.0.0".into(),
        });
        assert!(
            approve_lookup(
                &s,
                p.clone(),
                extra.clone(),
                &lookup_phrase(&p, &extra).unwrap()
            )
            .is_err()
        );
        let mut missing = exact.clone();
        missing.retain(|r| r.version != "3.0.0");
        assert!(
            approve_lookup(
                &s,
                p.clone(),
                missing.clone(),
                &lookup_phrase(&p, &missing).unwrap()
            )
            .is_err()
        );
        let id = source_lookup(&s, &p, &exact);
        fs::write(p.source.repo.join("composer.json"), b"{}\n").unwrap();
        let mut provider = Captured::new(Fault::None);
        assert!(acquire(&s, &id, &mut provider).is_err());
        assert!(provider.calls.is_empty());
    }
    #[test]
    fn canonical_origin_reference_and_aggregate_budget() {
        let r = ExactRelease {
            name: "psr/log".into(),
            version: "3.0.2".into(),
        };
        let source = "https://github.com/php-fig/log.git";
        let dist = format!("https://api.github.com/repos/php-fig/log/zipball/{LOG302}");
        let id = canonical_identity(&r, source, &dist, LOG302).unwrap();
        for s in [
            "https://github.com:443/php-fig/log.git",
            "https://user@github.com/php-fig/log.git",
            "https://github.com/php-fig/../log.git",
            "https://github.com/php-fig/%6cog.git",
            "https://github.com/php-fig/log.git?token=bad",
            "http://github.com/php-fig/log.git",
            "https://github.com/../log.git",
            "https://github.com/php-fig/log",
        ] {
            assert!(canonical_identity(&r, s, &dist, LOG302).is_err());
        }
        for d in [
            "https://unexpected.invalid/zip",
            "https://api.github.com/repos/php-fig/log/zipball/other",
        ] {
            assert!(canonical_identity(&r, source, d, LOG302).is_err());
        }
        let mut forged = id.clone();
        forged.download_url = "https://unexpected.invalid/zip".into();
        assert!(Endpoint::Zip(forged).url().is_err());
        let mut provider = Captured::new(Fault::None);
        assert!(
            response(
                &mut provider,
                &Endpoint::Zip(id.clone()),
                Instant::now(),
                EACH_LIMIT
            )
            .is_err()
        );
        assert!(
            response(
                &mut provider,
                &Endpoint::Zip(id),
                Instant::now() + BATCH,
                EACH_LIMIT + 1
            )
            .is_err()
        );
        assert!(provider.calls.is_empty());
    }
    #[test]
    #[ignore = "explicitly authorized one-run public Linux synthetic CI only; never execute on cloud by default"]
    fn live_public_codeload_synthetic_preview() {
        // Guard exact canonical public CI identity AND explicit owner-reviewed
        // workflow environment. This test cannot change production readiness.
        ci_guard().unwrap();
        let (_t, s, p, exact) = fixture();
        let id = source_lookup(&s, &p, &exact);
        let a = acquire(&s, &id, &mut Direct::default())
            .expect("Exact bounded direct HTTPS public synthetic source acquisition failed");
        let phrase = format!("TRUST LOCAL COMPOSER SOURCE {}", &a.preview_id[..12]);
        let b = approve_preview(&s, a, &p, &phrase, cache_key)
            .expect("Exact downloaded source preview rejected");
        assert_eq!(b.sources.len(), 3);
        for src in &b.sources {
            assert_eq!(
                scan::hash(b.archive(&src.name, &src.version).unwrap()),
                src.archive_sha256
            );
        }
        eprintln!(
            "PASS real fixed Packagist + codeload synthetic source preview; local bytes only, no publisher proof, no production gate"
        );
    }
}
