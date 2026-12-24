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
    pub notifications: ProjectNotifications,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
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
        || !p.public_npm && !p.allowed_scopes.is_empty()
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
    let body = Profile {
        id: input.id,
        name: input.name,
        repo: root,
        default_branch: input.default_branch,
        branches,
        public_npm: input.public_npm,
        allowed_scopes,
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
    if confirmation != format!("REMOVE PROJECT {id}") {
        return Err("Project confirmation mismatch".into());
    }
    let (b, _) = get(store, id)?;
    store.named_remove::<Profile>("projects", id, &b.digest)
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
        || registry == "public-npm" && !p.public_npm
        || scopes.iter().any(|s| !p.allowed_scopes.contains(s))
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
    let (binding, p, branch) = select(store, id, branch)?;
    let key = report_key(&binding, &branch)?;
    let _lease = store.operation_lease("reports", &key)?;
    let lookup = if p.public_npm {
        Lookup::Public {
            allowed_scopes: &p.allowed_scopes,
            fetch,
        }
    } else {
        Lookup::None
    };
    let mut report = scan::scan(&p.repo, &branch, false, lookup)?;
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
    let (binding, profile, selected) = select(store, id, branch)?;
    let started = approval::now_ms()?;
    let result = scan_with_raw(store, id, Some(&selected), fetch);
    let finished = approval::now_ms()?;
    match &result {
        Ok((scan_id, report)) => {
            let status = if report.report.summary.unchecked == 0 {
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
        complete: r.summary.unchecked == 0,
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
        || index.complete != (r.summary.unchecked == 0)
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
        remove(&store, "another", "REMOVE PROJECT another").unwrap();
        assert_eq!(list(&store).unwrap().len(), 1);
        assert!(repo.join("package.json").exists());
    }
}
