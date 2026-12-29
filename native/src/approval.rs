//! Native exact-version plan and short-lived approval receipt. This module never
//! changes repository files, invokes npm or authorizes automatic upgrades.
use crate::{
    Result, npm,
    repository::Scope,
    scan::{self, Digests, Lookup, Report},
    state::{PLANS, RECEIPTS, SCANS, Store},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
const APPROVAL_MS: u64 = 30 * 60 * 1000;
fn omit_false(v: &bool) -> bool {
    !*v
}

pub(crate) fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredScan {
    pub created_at_ms: u64,
    pub report: Report,
    #[serde(default, skip_serializing_if = "omit_false")]
    pub local_npm_preview_scan: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub id: String,
    #[serde(default)]
    pub target: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Change {
    pub id: String,
    pub category: String,
    pub name: String,
    pub from: String,
    pub declared: String,
    pub target: String,
    pub update_type: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub created_at_ms: u64,
    pub scan_id: String,
    pub scope: Scope,
    pub source_digests: Digests,
    pub registry: String,
    pub allowed_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<crate::project::Binding>,
    pub changes: Vec<Change>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_npm: Option<crate::local_npm_config::Profile>,
    #[serde(default, skip_serializing_if = "omit_false")]
    pub local_npm_preview_only: bool,
    #[serde(default, skip_serializing_if = "omit_false")]
    pub local_npm_allow_unrelated_dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_npm_dirty_pair_identity: Option<[DirtyFileIdentity; 2]>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirtyFileIdentity {
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
}
pub(crate) fn dirty_file_identity(path: &Path) -> Result<DirtyFileIdentity> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path)?;
        let mode = m.mode() & 0o7777;
        if !m.is_file()
            || m.file_type().is_symlink()
            || dunce::canonicalize(path)? != path
            || m.nlink() != 1
            || mode & 0o7000 != 0
            || mode & 0o200 == 0
        {
            return Err("Unsafe package file identity or permissions for dirty apply".into());
        }
        Ok(DirtyFileIdentity {
            device: m.dev(),
            inode: m.ino(),
            mode,
        })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = path;
        Err("Dirty local npm application qualified only on Linux x64".into())
    }
}
pub(crate) fn dirty_pair_identity(repo: &Path) -> Result<[DirtyFileIdentity; 2]> {
    Ok([
        dirty_file_identity(&repo.join("package.json"))?,
        dirty_file_identity(&repo.join("package-lock.json"))?,
    ])
}
pub(crate) fn dirty_apply_supported() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub plan_id: String,
    pub branch: String,
    pub commit: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
}

pub fn scan_and_store(
    store: &Store,
    repo: &Path,
    branch: &str,
    working: bool,
    lookup: Lookup<'_>,
) -> Result<(String, StoredScan)> {
    let report = scan::scan(repo, branch, working, lookup)?;
    store_report(store, report)
}
pub(crate) fn store_report(store: &Store, report: Report) -> Result<(String, StoredScan)> {
    store_report_mode(store, report, false)
}
pub(crate) fn store_preview_report(store: &Store, report: Report) -> Result<(String, StoredScan)> {
    store_report_mode(store, report, true)
}
fn store_report_mode(
    store: &Store,
    report: Report,
    local_npm_preview_scan: bool,
) -> Result<(String, StoredScan)> {
    let stored = StoredScan {
        created_at_ms: now_ms()?,
        report,
        local_npm_preview_scan,
    };
    let id = store.put(SCANS, &stored)?;
    Ok((id, stored))
}
fn diff(from: &str, target: &str) -> Result<String> {
    let old = npm::stable(from).ok_or("Invalid stable source version")?;
    let new = npm::stable(target).ok_or("Invalid stable target version")?;
    if new <= old {
        return Err("Target must be a newer stable version".into());
    }
    Ok(if old.major != new.major {
        "major"
    } else if old.minor != new.minor {
        "minor"
    } else {
        "patch"
    }
    .into())
}
fn draft(
    scan_id: &str,
    stored: &StoredScan,
    selections: &[Selection],
    created_at_ms: u64,
) -> Result<Plan> {
    let r = &stored.report;
    if stored.local_npm_preview_scan || !r.root_node || r.ecosystem != "npm" || !r.root_complete() {
        return Err("Only complete root npm reports may authorize upgrades".into());
    }
    if r.mode != "committed" {
        return Err("Working-tree scan is read-only; commit before approving".into());
    }
    if selections.is_empty() || selections.len() > 100 {
        return Err("Select 1 to 100 exact package targets".into());
    }
    if r.rows.len() > 1000
        || r.summary.total != r.rows.len()
        || r.rows.iter().map(|r| &r.id).collect::<BTreeSet<_>>().len() != r.rows.len()
    {
        return Err("Malformed native scan report".into());
    }
    let mut seen = BTreeSet::new();
    let mut changes = Vec::new();
    for sel in selections {
        if !seen.insert(&sel.id) {
            return Err("Duplicate selection".into());
        }
        let row = r
            .rows
            .iter()
            .find(|row| row.id == sel.id)
            .ok_or("Selection was not present in scan")?;
        if !row.actionable
            || row.status != "update_available"
            || row.registry_evidence != "public_npm"
            || !npm::WRITABLE.contains(&row.category.as_str())
        {
            return Err("Package is not actionable".into());
        }
        let name = row
            .name
            .as_deref()
            .filter(|s| npm::package_name(s))
            .ok_or("Invalid package name")?;
        if row.id != format!("{}:{name}", row.category) {
            return Err("Selection identity mismatch".into());
        }
        let from = row
            .locked
            .as_deref()
            .ok_or("Unresolved locked source version")?;
        let declared = row.declared.as_str().ok_or("Invalid declared range")?;
        let source = npm::stable(from).ok_or("Invalid stable source version")?;
        if !npm::range(declared).is_some_and(|r| r.satisfies(&source)) {
            return Err("Declared range does not match locked source".into());
        }
        let target = sel
            .target
            .as_ref()
            .or(row.recommended.as_ref())
            .ok_or("No approved target available")?;
        if !row
            .allowed_targets
            .as_ref()
            .is_some_and(|v| v.contains(target))
        {
            return Err("Target was not present in original scan".into());
        }
        let update_type = diff(from, target)?;
        changes.push(Change {
            id: row.id.clone(),
            category: row.category.clone(),
            name: name.into(),
            from: from.into(),
            declared: declared.into(),
            target: target.clone(),
            update_type,
        });
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Plan {
        created_at_ms,
        scan_id: scan_id.into(),
        scope: r.scope.clone(),
        source_digests: r.source_digests.clone(),
        registry: r.registry.clone(),
        allowed_scopes: r.allowed_scopes.clone(),
        project: r.project.clone(),
        changes,
        local_npm: None,
        local_npm_preview_only: false,
        local_npm_allow_unrelated_dirty: false,
        local_npm_dirty_pair_identity: None,
    })
}
pub fn create_plan(
    store: &Store,
    scan_id: &str,
    selections: &[Selection],
) -> Result<(String, Plan)> {
    let s: StoredScan = store.get(SCANS, scan_id)?;
    let plan = draft(scan_id, &s, selections, now_ms()?)?;
    check_fresh(store, &plan)?;
    let id = store.put(PLANS, &plan)?;
    Ok((id, plan))
}
/// Explicit local registry lane uses a signed committed report for identities,
/// but permits user-entered stable exact versions when registry metadata was
/// intentionally withheld. No registry request is made by drafting a plan.
struct LocalDraftMode {
    preview_only: bool,
    allow_unrelated_dirty: bool,
    dirty_pair_identity: Option<[DirtyFileIdentity; 2]>,
}
fn draft_local(
    scan_id: &str,
    stored: &StoredScan,
    selections: &[Selection],
    created_at_ms: u64,
    profile: crate::local_npm_config::Profile,
    mode: LocalDraftMode,
) -> Result<Plan> {
    let LocalDraftMode {
        preview_only,
        allow_unrelated_dirty,
        dirty_pair_identity,
    } = mode;
    let r = &stored.report;
    if !r.root_node
        || r.ecosystem != "npm"
        || r.mode != "committed"
        || r.project.is_none()
        || (preview_only && allow_unrelated_dirty)
        || stored.local_npm_preview_scan != (preview_only || allow_unrelated_dirty)
        || allow_unrelated_dirty != dirty_pair_identity.is_some()
        || (allow_unrelated_dirty && !dirty_apply_supported())
        || (!(preview_only || allow_unrelated_dirty) && r.scope.dirty)
        || r.scope.checked_out.as_deref() != Some(r.scope.branch.as_str())
        || r.root_coverage_incomplete
        || !r.coverage_warnings.is_empty()
        || selections.is_empty()
        || selections.len() > 100
        || r.rows.len() > 1000
        || r.rows
            .iter()
            .map(|row| &row.id)
            .collect::<BTreeSet<_>>()
            .len()
            != r.rows.len()
    {
        return Err("Fresh clean registered root npm report and exact selections required".into());
    }
    let mut seen = BTreeSet::new();
    let mut changes = Vec::new();
    for sel in selections {
        if !seen.insert(&sel.id) {
            return Err("Duplicate selection".into());
        }
        let row = r
            .rows
            .iter()
            .find(|row| row.id == sel.id)
            .ok_or("Selection not in scan")?;
        let name = row
            .name
            .as_deref()
            .filter(|n| npm::package_name(n))
            .ok_or("Invalid package identity")?;
        let from = row.locked.as_deref().ok_or("Unresolved locked version")?;
        let declared = row.declared.as_str().ok_or("Invalid package declaration")?;
        let target = sel
            .target
            .as_deref()
            .ok_or("Enter an exact stable version")?;
        if row.id != format!("{}:{name}", row.category)
            || !npm::WRITABLE.contains(&row.category.as_str())
            || !npm::stable(from)
                .zip(npm::range(declared))
                .is_some_and(|(v, r)| r.satisfies(&v))
        {
            return Err("Unsupported direct package selection".into());
        }
        changes.push(Change {
            id: row.id.clone(),
            category: row.category.clone(),
            name: name.into(),
            from: from.into(),
            declared: declared.into(),
            target: target.into(),
            update_type: diff(from, target)?,
        });
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Plan {
        created_at_ms,
        scan_id: scan_id.into(),
        scope: r.scope.clone(),
        source_digests: r.source_digests.clone(),
        registry: r.registry.clone(),
        allowed_scopes: r.allowed_scopes.clone(),
        project: r.project.clone(),
        changes,
        local_npm: Some(profile),
        local_npm_preview_only: preview_only,
        local_npm_allow_unrelated_dirty: allow_unrelated_dirty,
        local_npm_dirty_pair_identity: dirty_pair_identity,
    })
}

pub(crate) fn check_dirty_target_index(repo: &Path) -> Result<()> {
    if !crate::repository::git(
        repo,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--",
            "package.json",
            "package-lock.json",
        ],
    )?
    .is_empty()
        || !crate::repository::git(
            repo,
            &[
                "ls-files",
                "-u",
                "-z",
                "--",
                "package.json",
                "package-lock.json",
            ],
        )?
        .is_empty()
    {
        return Err("Package files have staged changes; dirty application unavailable".into());
    }
    Ok(())
}
pub(crate) fn check_dirty_config(plan: &Plan) -> Result<()> {
    let p = plan
        .local_npm
        .as_ref()
        .ok_or("Local registry plan required")?;
    let c = crate::repository::scope(&plan.scope.repo, &plan.scope.branch)?;
    if c.commit != plan.scope.commit
        || c.reference != plan.scope.reference
        || c.checked_out.as_deref() != Some(plan.scope.branch.as_str())
        || c.repo != plan.scope.repo
    {
        return Err("Selected branch moved; rescan".into());
    }
    if !crate::repository::git(
        &c.repo,
        &[
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--",
            ".npmrc",
        ],
    )?
    .is_empty()
    {
        return Err(
            "Project .npmrc has uncommitted changes; review a clean configuration first".into(),
        );
    }
    if let Some(old) = crate::repository::snapshot_file(&plan.scope, ".npmrc", false)? {
        let work = crate::repository::snapshot_file(&c, ".npmrc", true)?
            .ok_or("Project .npmrc changed")?;
        if old != work
            && std::str::from_utf8(&old)?.replace("\r\n", "\n")
                != std::str::from_utf8(&work)?.replace("\r\n", "\n")
        {
            return Err("Project .npmrc changed".into());
        }
    }
    if crate::local_npm_config::Config::discover(&plan.scope.repo)?.profile != *p {
        return Err("Local npm config or credential source changed; review a fresh plan".into());
    }
    Ok(())
}
/// Committed-source lanes require exact current selected branch and tracked regular pair.
/// Only safe CRLF equivalence is accepted; staged relevant or conflicting lock changes block.
pub(crate) fn preview_scope(scope: &Scope) -> Result<(Vec<u8>, Vec<u8>)> {
    use crate::repository as repo;
    let c = repo::scope(&scope.repo, &scope.branch)?;
    if c.checked_out.as_deref() != Some(scope.branch.as_str()) {
        return Err("Check out the selected branch yourself before preparing local npm".into());
    }
    if c.repo != scope.repo || c.commit != scope.commit || c.reference != scope.reference {
        return Err("Selected branch moved; rescan".into());
    }
    for f in [
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "pnpm-workspace.yaml",
    ] {
        if repo::snapshot_has(scope, f, false)? || repo::snapshot_has(&c, f, true)? {
            return Err("Competing or workspace lockfiles are unsupported".into());
        }
    }
    if !repo::git(
        &c.repo,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--",
            "package.json",
            "package-lock.json",
            ".npmrc",
        ],
    )?
    .is_empty()
        || !repo::git(
            &c.repo,
            &[
                "ls-files",
                "-u",
                "-z",
                "--",
                "package.json",
                "package-lock.json",
                ".npmrc",
            ],
        )?
        .is_empty()
    {
        return Err(
            "Package files or local npm configuration have staged changes; preview unavailable"
                .into(),
        );
    }
    let normalized =
        |b: &[u8]| -> Result<String> { Ok(std::str::from_utf8(b)?.replace("\r\n", "\n")) };
    let read_pair = |f: &str| -> Result<Vec<u8>> {
        let old = repo::snapshot_file(scope, f, false)?.ok_or("Missing committed root npm pair")?;
        let work = repo::snapshot_file(&c, f, true)?
            .ok_or("Root npm pair is missing from checked-out worktree")?;
        if old != work && normalized(&old)? != normalized(&work)? {
            return Err(
                "package.json or package-lock.json has uncommitted changes; preview unavailable"
                    .into(),
            );
        }
        Ok(old)
    };
    let m = read_pair("package.json")?;
    let l = read_pair("package-lock.json")?;
    if !repo::git(
        &c.repo,
        &[
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--",
            ".npmrc",
        ],
    )?
    .is_empty()
    {
        return Err(
            "Project .npmrc has uncommitted changes; review a clean configuration first".into(),
        );
    }
    if let Some(old) = repo::snapshot_file(scope, ".npmrc", false)? {
        let work = repo::snapshot_file(&c, ".npmrc", true)?.ok_or("Project .npmrc changed")?;
        if old != work && normalized(&old)? != normalized(&work)? {
            return Err(
                "Project .npmrc has uncommitted changes; review a clean configuration first".into(),
            );
        }
    }
    let after = repo::scope(&scope.repo, &scope.branch)?;
    if after.repo != c.repo
        || after.commit != c.commit
        || after.reference != c.reference
        || after.checked_out != c.checked_out
    {
        return Err("Selected branch moved; rescan".into());
    }
    Ok((m, l))
}
fn report_shape(r: &Report) -> bool {
    r.root_node
        && r.ecosystem == "npm"
        && r.project.is_some()
        && !r.root_coverage_incomplete
        && r.coverage_warnings.is_empty()
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocalNpmAvailability {
    pub can_prepare: bool,
    pub preview_only: bool,
    pub can_prepare_dirty_apply: bool,
    pub reason: String,
}
pub(crate) fn local_availability(
    store: &Store,
    stored: &StoredScan,
    ordinary_fresh: bool,
) -> LocalNpmAvailability {
    let r = &stored.report;
    let make = |can_prepare, preview_only, reason: &str| LocalNpmAvailability {
        can_prepare,
        preview_only,
        can_prepare_dirty_apply: false,
        reason: reason.into(),
    };
    let Ok(c) = crate::repository::scope(&r.scope.repo, &r.scope.branch) else {
        return make(false, false, "Selected repository or branch unavailable");
    };
    if c.checked_out.as_deref() != Some(r.scope.branch.as_str()) {
        return make(
            false,
            false,
            "Check out the selected branch yourself before preparing local npm",
        );
    }
    if !report_shape(r) {
        return make(
            false,
            false,
            "Fresh registered committed root npm report required",
        );
    }
    if stored.local_npm_preview_scan {
        if r.mode != "committed" {
            return make(
                false,
                false,
                "Fresh registered committed root npm report required",
            );
        }
        if now_ms().map_or(true, |now| {
            now < stored.created_at_ms || now - stored.created_at_ms > APPROVAL_MS
        }) {
            return make(
                false,
                true,
                "Committed preview scan expired; scan committed npm again",
            );
        }
        return match preview_scope(&r.scope) {
            Ok((m, l))
                if scan::hash(&m) == r.source_digests.manifest
                    && r.source_digests.lock.as_deref() == Some(scan::hash(&l).as_str()) =>
            {
                let mut a = make(
                    true,
                    true,
                    "Preview uses committed files only; no application, even after the worktree becomes clean",
                );
                if c.dirty && dirty_apply_supported() && dirty_pair_identity(&c.repo).is_ok() {
                    a.can_prepare_dirty_apply = true;
                    a.reason="Committed package pair unchanged. Choose preview only or explicitly authorize updating only the package pair; uncommitted code is not tested.".into();
                }
                if !dirty_apply_supported() {
                    a.reason="Committed preview only on this platform; dirty apply is qualified only on Linux x64".into();
                }
                a
            }
            Ok(_) => make(
                false,
                true,
                "Committed file identity changed; scan committed npm again",
            ),
            Err(e) => make(
                false,
                false,
                &crate::local_npm_config::safe_error(e.as_ref()),
            ),
        };
    }
    if ordinary_fresh
        && !c.dirty
        && !r.scope.dirty
        && r.mode == "committed"
        && r.scope.checked_out.as_deref() == Some(r.scope.branch.as_str())
    {
        if crate::project::local_preview_requires_new_scan(store, stored).unwrap_or(true) {
            return make(
                false,
                false,
                "Fresh clean scan required after committed npm preview",
            );
        }
        return make(true, false, "Fresh clean selected root npm report");
    }
    if c.dirty {
        return match preview_scope(&c) {
            Ok(_) => make(
                false,
                true,
                "Unrelated local changes present. Scan committed npm explicitly for preview only",
            ),
            Err(e) => make(
                false,
                false,
                &crate::local_npm_config::safe_error(e.as_ref()),
            ),
        };
    }
    make(false, false, "Fresh clean selected branch report required")
}

pub(crate) fn require_local_plan_after_preview(store: &Store, plan: &Plan) -> Result<()> {
    if plan.local_npm.is_some()
        && !plan.local_npm_preview_only
        && !plan.local_npm_allow_unrelated_dirty
    {
        let s: StoredScan = store.get(SCANS, &plan.scan_id)?;
        if crate::project::local_preview_requires_new_scan(store, &s)? {
            return Err("Fresh clean scan required after committed npm preview".into());
        }
    }
    Ok(())
}
pub(crate) fn local_can_apply(store: &Store, plan: &Plan, status: &str) -> bool {
    if plan.local_npm_preview_only
        || status != "prepared"
        || require_local_plan_after_preview(store, plan).is_err()
    {
        return false;
    }
    if plan.local_npm_allow_unrelated_dirty {
        return check_local_before_prepare(plan).is_ok();
    }
    crate::repository::scope(&plan.scope.repo, &plan.scope.branch).is_ok_and(|c| {
        !c.dirty
            && c.repo == plan.scope.repo
            && c.commit == plan.scope.commit
            && c.reference == plan.scope.reference
            && c.checked_out.as_deref() == Some(plan.scope.branch.as_str())
    })
}
pub(crate) fn check_local_before_prepare(plan: &Plan) -> Result<()> {
    let profile = plan
        .local_npm
        .as_ref()
        .ok_or("Local registry plan required")?;
    if plan.local_npm_preview_only || plan.local_npm_allow_unrelated_dirty {
        if plan.local_npm_preview_only && plan.local_npm_allow_unrelated_dirty {
            return Err("Conflicting local npm lanes".into());
        }
        let (m, l) = preview_scope(&plan.scope)?;
        if scan::hash(&m) != plan.source_digests.manifest
            || plan.source_digests.lock.as_deref() != Some(scan::hash(&l).as_str())
        {
            return Err("Selected manifest or lock changed; rescan".into());
        }
        if plan.local_npm_allow_unrelated_dirty
            && plan.local_npm_dirty_pair_identity.as_ref()
                != Some(&dirty_pair_identity(&plan.scope.repo)?)
        {
            return Err("Reviewed package file identity or permissions changed".into());
        }
        if crate::local_npm_config::Config::discover(&plan.scope.repo)?.profile != *profile {
            return Err(
                "Local npm config or credential source changed; review a fresh plan".into(),
            );
        }
    } else {
        let c = crate::repository::scope(&plan.scope.repo, &plan.scope.branch)?;
        if c.dirty
            || c.checked_out.as_deref() != Some(plan.scope.branch.as_str())
            || c.commit != plan.scope.commit
            || c.reference != plan.scope.reference
        {
            return Err("Clean exact selected worktree required".into());
        }
    }
    local_source(plan).map(|_| ())
}
pub(crate) fn local_source(plan: &Plan) -> Result<(Vec<u8>, Vec<u8>)> {
    let profile = plan.local_npm.as_ref().ok_or("Not a local registry plan")?;
    let current = crate::repository::scope(&plan.scope.repo, &plan.scope.branch)?;
    if current.commit != plan.scope.commit || current.reference != plan.scope.reference {
        return Err("Selected branch moved; rescan".into());
    }
    for f in [
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "pnpm-workspace.yaml",
    ] {
        if crate::repository::snapshot_has(&plan.scope, f, false)? {
            return Err("Competing or workspace lockfiles are unsupported".into());
        }
    }
    let m = crate::repository::snapshot_file(&plan.scope, "package.json", false)?
        .ok_or("Missing committed manifest")?;
    let l = crate::repository::snapshot_file(&plan.scope, "package-lock.json", false)?
        .ok_or("Missing committed npm lock")?;
    if scan::hash(&m) != plan.source_digests.manifest
        || plan.source_digests.lock.as_deref() != Some(scan::hash(&l).as_str())
    {
        return Err("Selected manifest or lock changed; rescan".into());
    }
    crate::local_npm_verify::validate_input(&m, &l, &plan.changes, &profile.origins()?)?;
    crate::local_npm_verify::verify_origin_mapping(
        &l,
        &profile.default_registry,
        &profile.scoped_registries,
    )?;
    Ok((m, l))
}
pub fn create_local_plan(
    store: &Store,
    project_id: &str,
    branch: &str,
    scan_id: &str,
    selections: &[Selection],
    preview_only: bool,
    allow_unrelated_dirty: bool,
) -> Result<(String, Plan)> {
    let _lease = store.operation_lease("projects", project_id)?;
    if preview_only && allow_unrelated_dirty {
        return Err("Conflicting local npm lanes".into());
    }
    let stored = if preview_only || allow_unrelated_dirty {
        let s: StoredScan = store.get(SCANS, scan_id)?;
        let (binding, profile, selected) = crate::project::select(store, project_id, Some(branch))?;
        if !s.local_npm_preview_scan
            || s.report.project.as_ref() != Some(&binding)
            || s.report.scope.repo != profile.repo
            || s.report.scope.branch != selected
            || !local_availability(store, &s, false).can_prepare
            || (allow_unrelated_dirty
                && !local_availability(store, &s, false).can_prepare_dirty_apply)
        {
            return Err("Fresh explicit committed npm preview scan required".into());
        }
        s
    } else {
        let latest = crate::project::latest_report(store, project_id, Some(branch))?
            .ok_or("Latest report required")?;
        if latest.scan_id != scan_id
            || latest.stale
            || latest.working_tree_dirty
            || latest.stored.report.scope.branch != branch
            || latest
                .stored
                .report
                .project
                .as_ref()
                .is_none_or(|p| p.id != project_id)
        {
            return Err("Fresh selected branch report required".into());
        }
        if crate::project::local_preview_requires_new_scan(store, &latest.stored)? {
            return Err("Fresh clean scan required after committed npm preview".into());
        }
        latest.stored
    };
    let config = crate::local_npm_config::Config::discover(&stored.report.scope.repo)?;
    let dirty_identity = if allow_unrelated_dirty {
        Some(dirty_pair_identity(&stored.report.scope.repo)?)
    } else {
        None
    };
    let plan = draft_local(
        scan_id,
        &stored,
        selections,
        now_ms()?,
        config.profile,
        LocalDraftMode {
            preview_only,
            allow_unrelated_dirty,
            dirty_pair_identity: dirty_identity,
        },
    )?;
    check_fresh(store, &plan)?;
    check_local_before_prepare(&plan)?;
    let id = store.put(PLANS, &plan)?;
    Ok((id, plan))
}
pub fn check_fresh(store: &Store, plan: &Plan) -> Result<()> {
    let stored: StoredScan = store.get(SCANS, &plan.scan_id)?;
    let selections: Vec<_> = plan
        .changes
        .iter()
        .map(|c| Selection {
            id: c.id.clone(),
            target: Some(c.target.clone()),
        })
        .collect();
    let expected = if let Some(profile) = &plan.local_npm {
        draft_local(
            &plan.scan_id,
            &stored,
            &selections,
            plan.created_at_ms,
            profile.clone(),
            LocalDraftMode {
                preview_only: plan.local_npm_preview_only,
                allow_unrelated_dirty: plan.local_npm_allow_unrelated_dirty,
                dirty_pair_identity: plan.local_npm_dirty_pair_identity.clone(),
            },
        )?
    } else {
        draft(&plan.scan_id, &stored, &selections, plan.created_at_ms)?
    };
    if expected != *plan {
        return Err("Plan no longer matches original verified scan".into());
    }
    crate::project::verify_binding(
        store,
        plan.project.as_ref(),
        &plan.scope.repo,
        &plan.scope.branch,
        &plan.registry,
        &plan.allowed_scopes,
    )?;
    if plan.local_npm_preview_only {
        if !stored.local_npm_preview_scan {
            return Err("Fresh explicit committed npm preview scan required".into());
        }
        check_local_before_prepare(plan)
    } else if plan.local_npm.is_some() {
        local_source(plan).map(|_| ())
    } else {
        scan::verify_plan_snapshot(&plan.scope, &plan.source_digests, &plan.changes)
    }
}
pub fn approve(store: &Store, plan_id: &str, confirmation: &str) -> Result<(String, Receipt)> {
    let p: Plan = store.get(PLANS, plan_id)?;
    check_fresh(store, &p)?;
    if (p.local_npm_preview_only || p.local_npm_allow_unrelated_dirty)
        && now_ms()?
            .checked_sub(p.created_at_ms)
            .is_none_or(|age| age > APPROVAL_MS)
    {
        return Err("Committed preview plan expired; review again".into());
    }
    require_local_plan_after_preview(store, &p)?;
    if p.local_npm.is_some() {
        check_local_before_prepare(&p)?;
    }
    let prefix = if p.local_npm_allow_unrelated_dirty {
        "AUTHORIZE LOCAL NPM DIRTY APPLY "
    } else if p.local_npm_preview_only {
        "AUTHORIZE LOCAL NPM PREVIEW "
    } else if p.local_npm.is_some() {
        "AUTHORIZE LOCAL NPM "
    } else {
        "APPROVE "
    };
    if confirmation != format!("{prefix}{}", &plan_id[..12]) {
        return Err("Approval phrase mismatch".into());
    }
    let issued = now_ms()?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "Secure random generator failed")?;
    let nonce = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let receipt = Receipt {
        plan_id: plan_id.into(),
        branch: p.scope.branch,
        commit: p.scope.commit,
        issued_at_ms: issued,
        expires_at_ms: issued.checked_add(APPROVAL_MS).ok_or("Clock overflow")?,
        nonce,
    };
    let id = store.put(RECEIPTS, &receipt)?;
    Ok((id, receipt))
}
pub fn verify(store: &Store, plan_id: &str, receipt_id: &str) -> Result<Plan> {
    let p: Plan = store.get(PLANS, plan_id)?;
    let r: Receipt = store.get(RECEIPTS, receipt_id)?;
    let now = now_ms()?;
    if r.plan_id != plan_id
        || r.branch != p.scope.branch
        || r.commit != p.scope.commit
        || r.issued_at_ms > now
        || r.expires_at_ms <= now
        || r.expires_at_ms.checked_sub(r.issued_at_ms) != Some(APPROVAL_MS)
        || r.nonce.len() != 32
        || !r
            .nonce
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("Approval expired, malformed or wrong plan".into());
    }
    check_fresh(store, &p)?;
    if (p.local_npm_preview_only || p.local_npm_allow_unrelated_dirty)
        && now_ms()?
            .checked_sub(p.created_at_ms)
            .is_none_or(|age| age > APPROVAL_MS)
    {
        return Err("Committed preview plan expired; review again".into());
    }
    require_local_plan_after_preview(store, &p)?;
    if p.local_npm.is_some() {
        check_local_before_prepare(&p)?;
    }
    Ok(p)
}
#[cfg(test)]
pub(crate) mod committed_preview_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::fs;
    fn git(repo: &Path, args: &[&str]) {
        crate::repository::git(repo, args).unwrap();
    }
    pub(crate) fn fixture() -> (tempfile::TempDir, std::path::PathBuf, Store) {
        let t = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(t.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            git(&repo, &args)
        }
        let m = json!({"name":"fixture","version":"1.0.0","private":true,"dependencies":{"is-number":"6.0.0"}});
        let l = json!({"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":m["dependencies"]},"node_modules/is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([1u8;64]))}}});
        fs::write(
            repo.join("package.json"),
            serde_json::to_string_pretty(&m).unwrap() + "\n",
        )
        .unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_string_pretty(&l).unwrap() + "\n",
        )
        .unwrap();
        fs::write(repo.join("test.js"), b"committed source\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        git(&repo, &["branch", "other"]);
        let store = Store::new(&root.join("state")).unwrap();
        let p:crate::project::Input=serde_json::from_value(json!({"id":"fixture","name":"Fixture","repo":repo,"defaultBranch":"main","branches":["main","other"],"publicNpm":false,"allowedScopes":[]})).unwrap();
        crate::project::save(&store, p, false, "REGISTER PROJECT fixture").unwrap();
        (t, repo, store)
    }
    #[test]
    fn preview_scope_accepts_only_unrelated_dirty_and_exact_committed_files() {
        let (_t, repo, _store) = fixture();
        let main = crate::repository::scope(&repo, "main").unwrap();
        let (m, l) = preview_scope(&main).unwrap();
        fs::write(repo.join("test.js"), b"dirty private source\n").unwrap();
        let dirty = crate::repository::scope(&repo, "main").unwrap();
        assert!(dirty.dirty);
        assert_eq!(preview_scope(&dirty).unwrap(), (m.clone(), l.clone()));
        let copy = tempfile::tempdir().unwrap();
        crate::snapshot::copy_for_local_npm(&dirty, copy.path()).unwrap();
        assert_eq!(
            fs::read(copy.path().join("test.js")).unwrap(),
            b"committed source\n"
        );
        fs::write(
            repo.join("package.json"),
            String::from_utf8(m.clone()).unwrap().replace("\n", "\r\n"),
        )
        .unwrap();
        assert!(preview_scope(&dirty).is_ok());
        fs::write(repo.join("package.json"), b"{}").unwrap();
        assert!(preview_scope(&dirty).is_err());
        git(&repo, &["add", "package.json"]);
        fs::write(repo.join("package.json"), &m).unwrap();
        assert!(preview_scope(&dirty).is_err());
        git(&repo, &["reset", "HEAD", "--", "package.json"]);
        fs::write(
            repo.join(".npmrc"),
            b"registry=https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert!(preview_scope(&dirty).is_err());
        fs::remove_file(repo.join(".npmrc")).unwrap();
        let other = crate::repository::scope(&repo, "other").unwrap();
        assert!(
            preview_scope(&other)
                .unwrap_err()
                .to_string()
                .contains("Check out the selected branch")
        );
        fs::write(repo.join("yarn.lock"), b"unrelated manager").unwrap();
        assert!(preview_scope(&dirty).is_err());
    }
    #[test]
    fn explicit_preview_scan_is_signed_separate_and_permanent_mode() {
        let (_t, repo, store) = fixture();
        let (normal_id, normal) =
            crate::project::scan_with(&store, "fixture", Some("main"), &|_| {
                panic!("No network approved")
            })
            .unwrap();
        assert!(!normal.local_npm_preview_scan);
        assert!(local_availability(&store, &normal, true).can_prepare);
        assert!(
            !serde_json::to_value(&normal)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("localNpmPreviewScan")
        );
        fs::write(repo.join("test.js"), b"dirty source").unwrap();
        let avail = local_availability(&store, &normal, false);
        assert!(avail.preview_only && !avail.can_prepare);
        let latest = crate::project::local_npm_committed_scan(&store, "fixture", "main").unwrap();
        assert!(latest.stored.local_npm_preview_scan && latest.stale && latest.working_tree_dirty);
        let signed: StoredScan = store.get(SCANS, &latest.scan_id).unwrap();
        assert_eq!(signed, latest.stored);
        assert_eq!(
            local_availability(&store, &signed, false).can_prepare_dirty_apply,
            cfg!(all(target_os = "linux", target_arch = "x86_64"))
        );
        let current = crate::project::latest_report(&store, "fixture", Some("main"))
            .unwrap()
            .unwrap();
        assert_eq!(current.scan_id, normal_id);
        assert!(local_availability(&store, &signed, false).can_prepare);
        let sel = [Selection {
            id: "dependencies:is-number".into(),
            target: Some("7.0.0".into()),
        }];
        let profile = crate::local_npm_config::Profile {
            default_registry: "https://registry.npmjs.org/".into(),
            scoped_registries: Default::default(),
            credential_registries: vec![],
            credential_environment: vec![],
            fingerprint: "fixture".into(),
            runtime_node: "fixture".into(),
            runtime_cli: "fixture".into(),
            runtime_fingerprint: "fixture".into(),
            additional_ca: None,
        };
        let plan = draft_local(
            &latest.scan_id,
            &signed,
            &sel,
            now_ms().unwrap(),
            profile.clone(),
            LocalDraftMode {
                preview_only: true,
                allow_unrelated_dirty: false,
                dirty_pair_identity: None,
            },
        )
        .unwrap();
        assert!(plan.local_npm_preview_only);
        assert!(
            draft_local(
                &latest.scan_id,
                &signed,
                &sel,
                now_ms().unwrap(),
                profile,
                LocalDraftMode {
                    preview_only: false,
                    allow_unrelated_dirty: false,
                    dirty_pair_identity: None
                }
            )
            .is_err()
        );
        assert!(draft(&latest.scan_id, &signed, &sel, now_ms().unwrap()).is_err());
        fs::write(repo.join("test.js"), b"committed source\n").unwrap();
        assert!(!crate::repository::scope(&repo, "main").unwrap().dirty);
        assert!(local_availability(&store, &signed, false).preview_only);
        assert!(!local_availability(&store, &normal, true).can_prepare);
        assert!(crate::project::local_preview_requires_new_scan(&store, &normal).unwrap());
        assert!(
            create_local_plan(&store, "fixture", "main", &normal_id, &sel, false, false).is_err()
        );
        assert!(plan.local_npm_preview_only);
        assert!(crate::project::local_npm_committed_scan(&store, "fixture", "main").is_err());
    }
}
