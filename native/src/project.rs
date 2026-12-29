//! Multi-project local profiles with explicit selected branches and registry scope.
use crate::{
    Result,
    approval::{self, StoredScan},
    notification_settings::{self, ProjectNotifications},
    npm,
    registry::PublicRegistry,
    repository,
    scan::{self, Lookup, LookupResult},
    state::Store,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub id: String,
    pub digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Input {
    pub id: String,
    pub name: String,
    pub repo: PathBuf,
    pub default_branch: String,
    pub branches: Vec<String>,
    pub public_npm: bool,
    pub allowed_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_composer_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_yarn_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_bun_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_nuget_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub public_nested_npm: bool,
    #[serde(default)]
    pub notifications: Option<ProjectNotifications>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub repo: PathBuf,
    pub default_branch: String,
    pub branches: Vec<String>,
    pub public_npm: bool,
    pub allowed_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_composer_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_yarn_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_bun_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_nuget_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub public_nested_npm: bool,
    pub notifications: ProjectNotifications,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    // Older signed profiles omit this field, preserving their original digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_nonce: Option<String>,
}
fn is_false(value: &bool) -> bool {
    !*value
}
pub fn project_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
pub(crate) fn validate_draft_input(p: &Input) -> Result<()> {
    validate_input(p)
}
fn valid_names(names: &[String], valid: impl Fn(&str) -> bool) -> bool {
    names.len() <= 100
        && names.iter().collect::<BTreeSet<_>>().len() == names.len()
        && names.iter().all(|n| valid(n))
}
fn validate_input(p: &Input) -> Result<()> {
    if !project_id(&p.id)
        || p.name.trim().is_empty()
        || p.name.len() > 80
        || p.name.chars().any(char::is_control)
        || p.branches.is_empty()
        || p.branches.len() > 20
        || p.branches
            .iter()
            .any(|b| b.is_empty() || b.len() > 240 || b.starts_with('-') || b.starts_with("refs/"))
        || p.branches.iter().collect::<BTreeSet<_>>().len() != p.branches.len()
        || !p.branches.contains(&p.default_branch)
        || p.allowed_scopes.len() > 100
        || p.allowed_scopes.iter().collect::<BTreeSet<_>>().len() != p.allowed_scopes.len()
        || p.allowed_scopes.iter().any(|s| {
            !npm::package_name(s)
                && !(s.starts_with('@') && npm::package_name(&format!("{s}/example")))
        })
        || !p.public_npm && !p.allowed_scopes.is_empty() && !p.public_nested_npm
        || !valid_names(&p.public_yarn_packages, npm::package_name)
        || !valid_names(&p.public_bun_packages, npm::package_name)
        || !valid_names(&p.public_nuget_packages, |n| {
            crate::nuget::package_name(n) && n == n.to_ascii_lowercase()
        })
        || p.public_composer_packages.len() > 100
        || p.public_composer_packages
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != p.public_composer_packages.len()
        || p.public_composer_packages
            .iter()
            .any(|n| !crate::composer::package_name(n))
    {
        return Err("Invalid project branch or registry configuration".into());
    }
    if let Some(ref n) = p.notifications {
        notification_settings::validate_project(n)?;
    }
    Ok(())
}
fn validate_profile(p: &Profile) -> Result<()> {
    validate_input(&Input {
        id: p.id.clone(),
        name: p.name.clone(),
        repo: p.repo.clone(),
        default_branch: p.default_branch.clone(),
        branches: p.branches.clone(),
        public_npm: p.public_npm,
        allowed_scopes: p.allowed_scopes.clone(),
        public_composer_packages: p.public_composer_packages.clone(),
        public_yarn_packages: p.public_yarn_packages.clone(),
        public_bun_packages: p.public_bun_packages.clone(),
        public_nuget_packages: p.public_nuget_packages.clone(),
        public_nested_npm: p.public_nested_npm,
        notifications: Some(p.notifications.clone()),
    })?;
    if p.updated_at_ms < p.created_at_ms {
        return Err("Invalid project profile dates".into());
    }
    Ok(())
}
pub fn get(store: &Store, id: &str) -> Result<(Binding, Profile)> {
    if !project_id(id) {
        return Err("Invalid project ID".into());
    }
    let (digest, p) = store
        .named_get::<Profile>("projects", id)?
        .ok_or("Project not found")?;
    if p.id != id {
        return Err("Project identity mismatch".into());
    }
    validate_profile(&p)?;
    Ok((
        Binding {
            id: id.into(),
            digest,
        },
        p,
    ))
}
pub fn list(store: &Store) -> Result<Vec<(Binding, Profile)>> {
    store
        .named_list("projects")?
        .into_iter()
        .map(|id| get(store, &id))
        .collect()
}
pub fn save(
    store: &Store,
    input: Input,
    replace: bool,
    confirmation: &str,
) -> Result<(Binding, Profile)> {
    let _lease = store.operation_lease("projects", &input.id)?;
    save_expected(store, input, replace, confirmation, None)
}
pub(crate) fn save_expected(
    store: &Store,
    input: Input,
    replace: bool,
    confirmation: &str,
    expected: Option<Option<&str>>,
) -> Result<(Binding, Profile)> {
    validate_input(&input)?;
    let verb = if replace { "REPLACE" } else { "REGISTER" };
    if confirmation != format!("{verb} PROJECT {}", input.id) {
        return Err("Project confirmation mismatch".into());
    }
    let root = dunce::canonicalize(&input.repo)?;
    let observed = repository::branches(&root)?;
    if input.branches.iter().any(|b| !observed.contains(b)) {
        return Err("Choose existing exact local branches".into());
    }
    if !input.public_composer_packages.is_empty()
        || input.public_nested_npm
        || !input.public_yarn_packages.is_empty()
        || !input.public_bun_packages.is_empty()
        || !input.public_nuget_packages.is_empty()
    {
        if input.branches.len() != 1 {
            return Err("Additional ecosystem consent requires one reviewed branch".into());
        }
        let review = crate::setup::inspect(Some(&root), None, Some(&input.default_branch))?;
        if input
            .public_composer_packages
            .iter()
            .any(|n| !review.composer_candidates.contains(n))
            || input.public_nested_npm && review.nested_npm_roots.is_empty()
            || input
                .public_yarn_packages
                .iter()
                .any(|n| !review.yarn_candidates.contains(n))
            || input
                .public_bun_packages
                .iter()
                .any(|n| !review.bun_candidates.contains(n))
            || input
                .public_nuget_packages
                .iter()
                .any(|n| !review.nuget_candidates.contains(n))
        {
            return Err("Additional ecosystem consent does not match the reviewed branch".into());
        }
    }
    let existing = store.named_get::<Profile>("projects", &input.id)?;
    if let Some(expected) = expected
        && expected != existing.as_ref().map(|(id, _)| id.as_str())
    {
        return Err("Project configuration changed after preview".into());
    }
    if replace != existing.is_some() {
        return Err(if replace {
            "Project does not exist"
        } else {
            "Project already exists; explicit replace required"
        }
        .into());
    }
    if let Some((_, p)) = &existing {
        validate_profile(p)?;
    }
    let now = approval::now_ms()?;
    let mut branches = input.branches;
    branches.sort();
    let mut allowed_scopes = input.allowed_scopes;
    allowed_scopes.sort();
    let mut public_composer_packages = input.public_composer_packages;
    public_composer_packages.sort();
    let mut public_yarn_packages = input.public_yarn_packages;
    public_yarn_packages.sort();
    let mut public_bun_packages = input.public_bun_packages;
    public_bun_packages.sort();
    let mut public_nuget_packages = input.public_nuget_packages;
    public_nuget_packages.sort();
    let registration_nonce = match &existing {
        Some((_, p)) => p.registration_nonce.clone(),
        None => {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| "Secure random generator failed")?;
            Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
        }
    };
    let body = Profile {
        id: input.id,
        name: input.name,
        repo: root,
        default_branch: input.default_branch,
        branches,
        public_npm: input.public_npm,
        allowed_scopes,
        public_composer_packages,
        public_yarn_packages,
        public_bun_packages,
        public_nuget_packages,
        public_nested_npm: input.public_nested_npm,
        notifications: input.notifications.unwrap_or_else(|| {
            existing
                .as_ref()
                .map(|(_, p)| p.notifications.clone())
                .unwrap_or_default()
        }),
        created_at_ms: existing
            .as_ref()
            .map(|(_, p)| p.created_at_ms)
            .unwrap_or(now),
        updated_at_ms: existing
            .as_ref()
            .map(|(_, p)| now.max(p.updated_at_ms.saturating_add(1)))
            .unwrap_or(now),
        registration_nonce,
    };
    validate_profile(&body)?;
    let digest = store.named_save(
        "projects",
        &body.id,
        &body,
        existing.as_ref().map(|(id, _)| id.as_str()),
    )?;
    let (binding, p) = get(store, &body.id)?;
    if binding.digest != digest || p != body {
        return Err("Project write readback mismatch".into());
    }
    Ok((binding, p))
}
pub fn remove(store: &Store, id: &str, confirmation: &str) -> Result<()> {
    let (binding, _) = get(store, id)?;
    remove_expected(store, id, &binding.digest, confirmation)
}

/// Remove only the reviewed registration. Signed history and recovery records,
/// the checkout, and OS-vault credentials are deliberately retained.
pub fn remove_expected(
    store: &Store,
    id: &str,
    expected_digest: &str,
    confirmation: &str,
) -> Result<()> {
    if confirmation != format!("REMOVE PROJECT {id}") {
        return Err("Project confirmation mismatch".into());
    }
    let busy = |_| "Project is busy. Wait for the current check, setup, delivery or recovery to finish, then retry.";
    let _project = store.operation_lease("projects", id).map_err(busy)?;
    let _scheduler = store.operation_lease("schedulers", id).map_err(busy)?;
    let _delivery = store.operation_lease("delivery", id).map_err(busy)?;
    let (binding, _) = get(store, id)?;
    if binding.digest != expected_digest {
        return Err("Project changed after review; reopen removal and confirm again".into());
    }
    crate::transaction::ensure_removable(store, id)?;
    store.named_remove::<Profile>("projects", id, &binding.digest)
}
pub fn select(store: &Store, id: &str, branch: Option<&str>) -> Result<(Binding, Profile, String)> {
    let (binding, p) = get(store, id)?;
    let branch = branch.unwrap_or(&p.default_branch).to_owned();
    if !p.branches.contains(&branch) {
        return Err("Branch is outside saved project allowlist".into());
    }
    Ok((binding, p, branch))
}
pub(crate) fn verify_binding(
    store: &Store,
    binding: Option<&Binding>,
    repo: &Path,
    branch: &str,
    registry: &str,
    scopes: &[String],
) -> Result<()> {
    let Some(binding) = binding else {
        return Ok(());
    };
    let (current, p) = get(store, &binding.id)?;
    if current != *binding
        || p.repo != repo
        || !p.branches.iter().any(|b| b == branch)
        || match registry {
            "public-npm" => !p.public_npm || scopes.iter().any(|s| !p.allowed_scopes.contains(s)),
            "public-yarn" => {
                p.public_yarn_packages.is_empty()
                    || scopes.iter().any(|s| !p.public_yarn_packages.contains(s))
            }
            "public-bun" => {
                p.public_bun_packages.is_empty()
                    || scopes.iter().any(|s| !p.public_bun_packages.contains(s))
            }
            _ => !scopes.is_empty(),
        }
    {
        return Err(
            "Project profile changed or is no longer authorized; rescan and reapprove".into(),
        );
    }
    Ok(())
}
pub(crate) fn scan_with_raw(
    store: &Store,
    id: &str,
    branch: Option<&str>,
    fetch: &dyn Fn(&str) -> LookupResult,
) -> Result<(String, StoredScan)> {
    let _project = store.operation_lease("projects", id)?;
    scan_locked(store, id, branch, fetch, false)
}
pub(crate) fn scan_profile(
    p: &Profile,
    branch: &str,
    working: bool,
    fetch: &dyn Fn(&str) -> LookupResult,
    additional: bool,
) -> Result<scan::Report> {
    let root = if p.public_npm {
        Lookup::Public {
            allowed_scopes: &p.allowed_scopes,
            fetch,
        }
    } else {
        Lookup::None
    };
    // New nested scopes can share packages across manifests. Reuse each exact
    // result within this check and bound additional lookup time independently.
    let nested_cache =
        std::cell::RefCell::new(std::collections::BTreeMap::<String, LookupResult>::new());
    let nested_started = std::cell::Cell::new(None::<std::time::Instant>);
    let nested_fetch = |name: &str| {
        if let Some(v) = nested_cache.borrow().get(name).cloned() {
            return v;
        }
        let now = std::time::Instant::now();
        let started = nested_started.get().unwrap_or_else(|| {
            nested_started.set(Some(now));
            now
        });
        if nested_cache.borrow().len() >= 100
            || now.duration_since(started) >= std::time::Duration::from_secs(35)
        {
            return Err(scan::LookupFailure {
                code: "nested_lookup_budget",
                reason: "Additional Node lookup budget reached; remaining packages are unchecked",
            });
        }
        let value = fetch(name);
        nested_cache.borrow_mut().insert(name.into(), value.clone());
        value
    };
    let nested = if additional && p.public_nested_npm {
        Lookup::Public {
            allowed_scopes: &p.allowed_scopes,
            fetch: &nested_fetch,
        }
    } else {
        Lookup::None
    };
    // Per-scan budget and exact approved names, never reuse public npm consent.
    let packagist = crate::registry::PackagistRegistry::default();
    let get = |name: &str| packagist.fetch(name);
    let composer = if additional && !p.public_composer_packages.is_empty() {
        crate::composer::Lookup::Authorized {
            allowed_packages: &p.public_composer_packages,
            fetch: &get,
        }
    } else {
        crate::composer::Lookup::None
    };
    let yarn = if additional && !p.public_yarn_packages.is_empty() {
        Lookup::Public {
            allowed_scopes: &p.public_yarn_packages,
            fetch: &nested_fetch,
        }
    } else {
        Lookup::None
    };
    let bun = if additional && !p.public_bun_packages.is_empty() {
        Lookup::Public {
            allowed_scopes: &p.public_bun_packages,
            fetch: &nested_fetch,
        }
    } else {
        Lookup::None
    };
    let nuget_registry = crate::registry::NugetRegistry::default();
    let fetch_nuget = |name: &str| nuget_registry.fetch(name);
    let nuget = if additional && !p.public_nuget_packages.is_empty() {
        crate::nuget::Lookup::Authorized {
            allowed_packages: &p.public_nuget_packages,
            fetch: &fetch_nuget,
        }
    } else {
        crate::nuget::Lookup::None
    };
    scan::scan_with_lookups(
        &p.repo,
        branch,
        working,
        scan::ScanLookups {
            root,
            composer,
            nested,
            yarn,
            bun,
            nuget,
        },
    )
}

fn scan_locked(
    store: &Store,
    id: &str,
    branch: Option<&str>,
    fetch: &dyn Fn(&str) -> LookupResult,
    additional: bool,
) -> Result<(String, StoredScan)> {
    let (binding, p, branch) = select(store, id, branch)?;
    let key = report_key(&binding, &branch)?;
    let _lease = store.operation_lease("reports", &key)?;
    let mut report = scan_profile(&p, &branch, false, fetch, additional)?;
    report.project = Some(binding);
    verify_binding(
        store,
        report.project.as_ref(),
        &report.scope.repo,
        &report.scope.branch,
        &report.registry,
        &report.allowed_scopes,
    )?;
    let (id, stored) = approval::store_report(store, report)?;
    record_latest(store, &key, &id, &stored)?;
    Ok((id, stored))
}
fn scan_with_source(
    store: &Store,
    id: &str,
    branch: Option<&str>,
    fetch: &dyn Fn(&str) -> LookupResult,
    source: &str,
) -> Result<(String, StoredScan)> {
    let _project = store.operation_lease("projects", id)?;
    let (binding, profile, selected) = select(store, id, branch)?;
    let started = approval::now_ms()?;
    let result = scan_locked(store, id, Some(&selected), fetch, true);
    let finished = approval::now_ms()?;
    match &result {
        Ok((scan_id, report)) => {
            let status = if report.report.complete() {
                "completed"
            } else {
                "incomplete"
            };
            crate::history::record(
                store,
                &binding,
                &profile.repo,
                &selected,
                crate::history::Attempt {
                    source,
                    status,
                    started,
                    finished,
                    report: Some((scan_id, report)),
                    reason: if status == "incomplete" {
                        Some("Some packages could not be checked")
                    } else {
                        None
                    },
                },
            )
            .map_err(
                |_| "Scan saved, but check history could not be recorded; inspect local state",
            )?;
        }
        Err(_) => {
            crate::history::record(
                store,
                &binding,
                &profile.repo,
                &selected,
                crate::history::Attempt {
                    source,
                    status: "failed",
                    started,
                    finished,
                    report: None,
                    reason: Some("Scan could not complete; check repository and registry access"),
                },
            )?;
        }
    }
    result
}
pub(crate) fn scan_with(
    store: &Store,
    id: &str,
    branch: Option<&str>,
    fetch: &dyn Fn(&str) -> LookupResult,
) -> Result<(String, StoredScan)> {
    scan_with_source(store, id, branch, fetch, "manual")
}

pub(crate) fn local_npm_committed_scan(
    store: &Store,
    id: &str,
    branch: &str,
) -> Result<LatestReport> {
    let _lease = store.operation_lease("projects", id)?;
    let (binding, p, selected) = select(store, id, Some(branch))?;
    let scope = repository::scope(&p.repo, &selected)?;
    let _worktree = crate::transaction::lock_worktree(store, &scope.repo)?;
    crate::transaction::ensure_worktree_clear(store, &scope.repo)?;
    let (m, l) = crate::approval::preview_scope(&scope)?;
    if !scope.dirty {
        return Err("Use a fresh ordinary scan for a clean selected branch".into());
    }
    let mut report = scan::scan(&scope.repo, &selected, false, Lookup::None)?;
    if report.scope != scope
        || !report.root_node
        || report.ecosystem != "npm"
        || report.root_coverage_incomplete
        || !report.coverage_warnings.is_empty()
        || report.source_digests.manifest != scan::hash(&m)
        || report.source_digests.lock.as_deref() != Some(scan::hash(&l).as_str())
    {
        return Err("Fresh registered committed root npm report required".into());
    }
    report.project = Some(binding);
    verify_binding(
        store,
        report.project.as_ref(),
        &scope.repo,
        &scope.branch,
        &report.registry,
        &report.allowed_scopes,
    )?;
    crate::approval::preview_scope(&scope)?;
    let complete = report.complete();
    let (scan_id, stored) = approval::store_preview_report(store, report)?;
    record_preview_epoch(store, &scan_id, &stored)?;
    Ok(LatestReport {
        scan_id,
        stored,
        stale: true,
        working_tree_dirty: true,
        complete,
    })
}
pub fn scan_project(store: &Store, id: &str, branch: Option<&str>) -> Result<(String, StoredScan)> {
    let registry = PublicRegistry::default();
    scan_with(store, id, branch, &|name| registry.fetch(name))
}
pub(crate) fn scan_project_chat(
    store: &Store,
    id: &str,
    branch: Option<&str>,
) -> Result<(String, StoredScan)> {
    let registry = PublicRegistry::default();
    scan_with_source(store, id, branch, &|name| registry.fetch(name), "chat")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LatestIndex {
    project: Binding,
    branch: String,
    scan_id: String,
    checked_at_ms: u64,
    commit: String,
    complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LatestReport {
    pub scan_id: String,
    pub stored: StoredScan,
    pub stale: bool,
    pub working_tree_dirty: bool,
    pub complete: bool,
}
fn report_key(binding: &Binding, branch: &str) -> Result<String> {
    Ok(scan::hash(&serde_json::to_vec(&(binding, branch))?))
}

/// Separate signed preview epoch; never replaces the ordinary report cache,
/// history, or notification eligibility. Ordinary local plans require a clean
/// scan newer than the last explicit committed preview for this binding/branch.
fn record_preview_epoch(store: &Store, id: &str, stored: &StoredScan) -> Result<()> {
    let r = &stored.report;
    let project = r.project.clone().ok_or("Registered preview required")?;
    if !stored.local_npm_preview_scan {
        return Err("Expected explicit preview report".into());
    }
    let key = report_key(&project, &r.scope.branch)?;
    let old = store.named_get::<LatestIndex>("local-npm-preview-reports", &key)?;
    let index = LatestIndex {
        project,
        branch: r.scope.branch.clone(),
        scan_id: id.into(),
        checked_at_ms: stored.created_at_ms,
        commit: r.scope.commit.clone(),
        complete: r.complete(),
    };
    store.named_save(
        "local-npm-preview-reports",
        &key,
        &index,
        old.as_ref().map(|(id, _)| id.as_str()),
    )?;
    Ok(())
}
pub(crate) fn local_preview_requires_new_scan(store: &Store, stored: &StoredScan) -> Result<bool> {
    let r = &stored.report;
    let Some(binding) = r.project.as_ref() else {
        return Ok(false);
    };
    let key = report_key(binding, &r.scope.branch)?;
    let Some((_, idx)) = store.named_get::<LatestIndex>("local-npm-preview-reports", &key)? else {
        return Ok(false);
    };
    let seen: StoredScan = store.get(crate::state::SCANS, &idx.scan_id)?;
    if !seen.local_npm_preview_scan
        || idx.project != *binding
        || seen.report.project.as_ref() != Some(binding)
        || idx.branch != r.scope.branch
        || seen.report.scope.branch != idx.branch
        || seen.report.scope.repo != r.scope.repo
        || idx.commit != seen.report.scope.commit
        || idx.checked_at_ms != seen.created_at_ms
        || idx.complete != seen.report.complete()
    {
        return Err("Committed npm preview index identity mismatch".into());
    }
    Ok(stored.created_at_ms <= idx.checked_at_ms)
}
fn record_latest(store: &Store, key: &str, id: &str, report: &StoredScan) -> Result<()> {
    let r = &report.report;
    let project = r
        .project
        .clone()
        .ok_or("Registered project scan required")?;
    let old = store.named_get::<LatestIndex>("reports", key)?;
    let index = LatestIndex {
        project,
        branch: r.scope.branch.clone(),
        scan_id: id.into(),
        checked_at_ms: report.created_at_ms,
        commit: r.scope.commit.clone(),
        complete: r.complete(),
    };
    store.named_save(
        "reports",
        key,
        &index,
        old.as_ref().map(|(d, _)| d.as_str()),
    )?;
    Ok(())
}
pub fn latest_report(
    store: &Store,
    id: &str,
    branch: Option<&str>,
) -> Result<Option<LatestReport>> {
    let (binding, p, branch) = select(store, id, branch)?;
    let Some((_, index)) =
        store.named_get::<LatestIndex>("reports", &report_key(&binding, &branch)?)?
    else {
        return Ok(None);
    };
    let stored: StoredScan = store.get(crate::state::SCANS, &index.scan_id)?;
    let r = &stored.report;
    if index.project != binding
        || index.branch != branch
        || r.project.as_ref() != Some(&binding)
        || r.scope.repo != p.repo
        || r.scope.branch != branch
        || index.commit != r.scope.commit
        || index.checked_at_ms != stored.created_at_ms
        || index.complete != r.complete()
    {
        return Err("Latest report index identity mismatch".into());
    }
    verify_binding(
        store,
        r.project.as_ref(),
        &r.scope.repo,
        &r.scope.branch,
        &r.registry,
        &r.allowed_scopes,
    )?;
    let current = repository::scope(&p.repo, &branch)?;
    let stale = current.commit != index.commit || !repository::notification_fresh(&r.scope);
    Ok(Some(LatestReport {
        scan_id: index.scan_id,
        stored,
        stale,
        working_tree_dirty: current.dirty,
        complete: index.complete,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{approval::Selection, scan::Metadata};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::fs;
    #[test]
    fn legacy_profiles_do_not_gain_additional_registry_permission() {
        let legacy = serde_json::json!({"id":"fixture","name":"Fixture","repo":"synthetic",
            "defaultBranch":"main","branches":["main"],"publicNpm":true,"allowedScopes":[],
            "notifications":crate::notification_settings::ProjectNotifications::default(),
            "createdAtMs":1,"updatedAtMs":1});
        let p: Profile = serde_json::from_value(legacy.clone()).unwrap();
        assert!(p.public_composer_packages.is_empty());
        assert!(
            p.public_yarn_packages.is_empty()
                && p.public_bun_packages.is_empty()
                && p.public_nuget_packages.is_empty()
        );
        assert!(!p.public_nested_npm);
        assert_eq!(serde_json::to_value(&p).unwrap(), legacy);
        assert!(validate_profile(&p).is_ok());
    }
    fn git(repo: &Path, args: &[&str]) {
        repository::git(repo, args).unwrap();
    }
    #[test]
    fn multiple_projects_and_stale_bound_approval() {
        let d = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(d.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"is-number":"6.0.0"}});
        let l = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([0u8;64]))}}});
        fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_vec(&l).unwrap(),
        )
        .unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        git(&repo, &["branch", "feature"]);
        let store = Store::new(&root.join("state")).unwrap();
        let p = Input {
            id: "sample".into(),
            name: "Sample".into(),
            repo: repo.clone(),
            default_branch: "feature".into(),
            branches: vec!["feature".into()],
            public_npm: true,
            allowed_scopes: vec![],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: None,
        };
        assert!(save(&store, p.clone(), false, "wrong").is_err());
        let (binding, _) = save(&store, p.clone(), false, "REGISTER PROJECT sample").unwrap();
        assert!(select(&store, "sample", Some("main")).is_err());
        let mut other = p.clone();
        other.id = "another".into();
        other.default_branch = "main".into();
        other.branches = vec!["main".into()];
        other.public_npm = false;
        save(&store, other, false, "REGISTER PROJECT another").unwrap();
        assert_eq!(list(&store).unwrap().len(), 2);
        let fetch = |_: &str| {
            Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let (scan_id, r) = scan_with(&store, "sample", None, &fetch).unwrap();
        assert_eq!(r.report.project.as_ref(), Some(&binding));
        let history = crate::history::entries(&store, "sample", "feature").unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].source, "manual");
        assert_eq!(history[0].status, "completed");
        assert_eq!(history[0].metrics.as_ref().unwrap().updates, 1);
        assert_eq!(
            crate::history::detail(&store, "sample", "feature", &history[0].id)
                .unwrap()
                .1,
            r
        );
        assert!(
            crate::history::entries(&store, "another", "main")
                .unwrap()
                .is_empty()
        );
        assert!(crate::history::detail(&store, "another", "main", &history[0].id).is_err());
        let at = 1_000_000;
        assert_eq!(
            crate::ignore::change_at(&store, &scan_id, "dependencies:is-number", 7, false, at)
                .unwrap(),
            ["dependencies:is-number"]
        );
        assert_eq!(
            crate::ignore::list_at(&store, &r.report, at + 86_400_000).unwrap(),
            ["dependencies:is-number"]
        );
        assert!(
            crate::ignore::list_at(&store, &r.report, at + 7 * 86_400_000)
                .unwrap()
                .is_empty()
        );
        let mut changed_report = r.report.clone();
        changed_report.rows[0].recommended = Some("8.0.0".into());
        changed_report.rows[0].latest = Some("8.0.0".into());
        assert!(
            crate::ignore::list_at(&store, &changed_report, at)
                .unwrap()
                .is_empty()
        );
        assert!(
            crate::ignore::change_at(&store, &scan_id, "dependencies:is-number", 7, true, at)
                .unwrap()
                .is_empty()
        );
        let (plan_id, _) = approval::create_plan(
            &store,
            &scan_id,
            &[Selection {
                id: "dependencies:is-number".into(),
                target: None,
            }],
        )
        .unwrap();
        let (receipt_id, _) =
            approval::approve(&store, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
        assert!(approval::verify(&store, &plan_id, &receipt_id).is_ok());
        let mut changed = p;
        changed.public_npm = false;
        save(&store, changed, true, "REPLACE PROJECT sample").unwrap();
        assert!(approval::verify(&store, &plan_id, &receipt_id).is_err());
        assert_eq!(
            crate::history::detail(&store, "sample", "feature", &history[0].id)
                .unwrap()
                .1,
            r
        );
        assert!(remove(&store, "another", "wrong").is_err());
        let (other_binding, other_profile) = get(&store, "another").unwrap();
        assert!(remove_expected(&store, "another", "stale", "REMOVE PROJECT another").is_err());
        for domain in ["projects", "schedulers", "delivery"] {
            let lease = store.operation_lease(domain, "another").unwrap();
            assert!(
                remove_expected(
                    &store,
                    "another",
                    &other_binding.digest,
                    "REMOVE PROJECT another"
                )
                .is_err()
            );
            assert_eq!(get(&store, "another").unwrap().0, other_binding);
            drop(lease);
        }
        let before = fs::read(repo.join("package.json")).unwrap();
        remove_expected(
            &store,
            "another",
            &other_binding.digest,
            "REMOVE PROJECT another",
        )
        .unwrap();
        assert_eq!(list(&store).unwrap().len(), 1);
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), before);
        let input = Input {
            id: other_profile.id,
            name: other_profile.name,
            repo: other_profile.repo,
            default_branch: other_profile.default_branch,
            branches: other_profile.branches,
            public_npm: other_profile.public_npm,
            allowed_scopes: other_profile.allowed_scopes,
            public_composer_packages: other_profile.public_composer_packages,
            public_yarn_packages: other_profile.public_yarn_packages,
            public_bun_packages: other_profile.public_bun_packages,
            public_nuget_packages: other_profile.public_nuget_packages,
            public_nested_npm: other_profile.public_nested_npm,
            notifications: Some(other_profile.notifications),
        };
        let (new_binding, _) = save(&store, input, false, "REGISTER PROJECT another").unwrap();
        assert_ne!(new_binding, other_binding);
        assert!(
            remove_expected(
                &store,
                "another",
                &other_binding.digest,
                "REMOVE PROJECT another"
            )
            .is_err()
        );
        assert_eq!(get(&store, "another").unwrap().0, new_binding);
    }
}
