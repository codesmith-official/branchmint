//! Local configuration draft for natural-language hosts. The engine verifies
//! exact paths and branches; a model may draft, never silently approve.
use crate::{
    Result, approval,
    notification_settings::ProjectNotifications,
    project::{self, Input, Profile},
    repository,
    scan::{self, Lookup},
    scheduler,
    state::Store,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inspection {
    pub repo: PathBuf,
    pub current_branch: Option<String>,
    pub selected_branch: Option<String>,
    pub branches: Vec<String>,
    pub commit: Option<String>,
    pub framework: Option<String>,
    pub ecosystem: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub composer_candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_npm_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_root_npm: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yarn_candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yarn_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bun_candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bun_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nuget_candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nuget_roots: Vec<String>,
}
pub fn inspect(
    repo: Option<&Path>,
    workspace: Option<&Path>,
    branch: Option<&str>,
) -> Result<Inspection> {
    let target = repo
        .or(workspace)
        .ok_or("Provide a repository path or accessible current workspace")?;
    let context = repository::current_workspace(target)?;
    if repo.is_some() && dunce::canonicalize(target)? != context.repo {
        return Err("Choose the actual Git repository root".into());
    }
    let selected = branch.map(str::to_owned).or(context.branch.clone());
    let status = if selected.is_none() {
        "branch_required"
    } else if selected
        .as_ref()
        .is_some_and(|b| !context.branches.contains(b))
    {
        "branch_not_found"
    } else {
        "valid"
    };
    let mut inspection = Inspection {
        repo: context.repo,
        current_branch: context.branch,
        selected_branch: selected,
        branches: context.branches,
        commit: None,
        framework: None,
        ecosystem: None,
        status: status.into(),
        public_candidates: vec![],
        composer_candidates: vec![],
        nested_npm_roots: vec![],
        has_root_npm: None,
        yarn_candidates: vec![],
        yarn_roots: vec![],
        bun_candidates: vec![],
        bun_roots: vec![],
        nuget_candidates: vec![],
        nuget_roots: vec![],
    };
    if status != "valid" {
        return Ok(inspection);
    }
    let report = scan::scan(
        &inspection.repo,
        inspection
            .selected_branch
            .as_deref()
            .ok_or("Branch required")?,
        false,
        Lookup::None,
    )?;
    let mut public = std::collections::BTreeSet::new();
    let mut yarn = std::collections::BTreeSet::new();
    let mut bun = std::collections::BTreeSet::new();
    let mut node_group = |root: &str, ecosystem: &str, rows: &[scan::Row]| {
        if matches!(ecosystem, "npm" | "pnpm") {
            if root != "." {
                inspection.nested_npm_roots.push(root.into());
            }
            public.extend(
                rows.iter()
                    .filter(|r| {
                        r.locked.is_some()
                            && (r.registry_evidence == "implicit_pnpm"
                                || r.registry_evidence == "public_npm"
                                    && r.name.as_deref().is_some_and(|n| n.starts_with('@')))
                    })
                    .filter_map(|r| r.name.clone()),
            );
        } else if matches!(ecosystem, "yarn" | "bun") {
            let names = rows
                .iter()
                .filter(|r| {
                    r.locked.is_some()
                        && r.reason_code.as_deref() == Some("registry_not_authorized")
                        && matches!(
                            r.registry_evidence.as_str(),
                            "public_npm" | "implicit_yarn" | "implicit_bun"
                        )
                })
                .filter_map(|r| r.name.clone());
            if ecosystem == "yarn" {
                inspection.yarn_roots.push(root.into());
                yarn.extend(names);
            } else {
                inspection.bun_roots.push(root.into());
                bun.extend(names);
            }
        }
    };
    if report.root_node {
        node_group(".", &report.ecosystem, &report.rows);
    }
    for g in &report.nested_npm_reports {
        node_group(&g.root, &g.ecosystem, &g.rows);
    }
    inspection.public_candidates = public.into_iter().collect();
    inspection.yarn_candidates = yarn.into_iter().collect();
    inspection.bun_candidates = bun.into_iter().collect();
    inspection.composer_candidates = report
        .composer_reports
        .iter()
        .flat_map(|g| g.rows.iter())
        .filter(|r| r.registry_evidence == "implicit_packagist" && r.locked.is_some())
        .map(|r| r.name.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    inspection.nuget_candidates = report
        .nuget_reports
        .iter()
        .flat_map(|g| g.rows.iter())
        .filter(|r| r.registry_evidence == "nuget_consent_candidate" && r.locked.is_some())
        .map(|r| r.name.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    inspection.nuget_roots = report
        .nuget_reports
        .iter()
        .map(|g| g.root.clone())
        .collect();
    inspection.has_root_npm =
        Some(report.root_node && matches!(report.ecosystem.as_str(), "npm" | "pnpm"));
    inspection.ecosystem = Some(report.ecosystem);
    inspection.framework = Some(report.framework);
    inspection.commit = Some(report.scope.commit);
    Ok(inspection)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub project_id: String,
    pub name: String,
    pub repo: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub branch: Option<String>,
    pub automatic_check: bool,
    pub interval_hours: u16,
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
    #[serde(default)]
    pub public_nested_npm: bool,
    pub notifications: Option<ProjectNotifications>,
    pub replace: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Draft {
    pub inspection: Inspection,
    pub input: Input,
    pub automatic_check: bool,
    pub interval_hours: u16,
    pub replace: bool,
    pub created_at_ms: u64,
    pub previous_project_digest: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupResult {
    pub project: Profile,
    pub schedule: scheduler::Schedule,
}
pub fn draft(store: &Store, request: Request) -> Result<(String, Draft)> {
    let inspection = inspect(
        request.repo.as_deref(),
        request.workspace.as_deref(),
        request.branch.as_deref(),
    )?;
    if inspection.status != "valid" {
        return Err(format!(
            "{}; choose an existing exact local branch",
            inspection.status
        )
        .into());
    }
    scheduler::interval(request.interval_hours)?;
    let root_public = inspection.has_root_npm == Some(true)
        && matches!(inspection.ecosystem.as_deref(), Some("npm" | "pnpm"));
    if request.automatic_check && (!request.public_npm || !root_public) {
        return Err("Automatic checks require explicit public npm permission".into());
    }
    if request
        .public_composer_packages
        .iter()
        .any(|n| !inspection.composer_candidates.contains(n))
    {
        return Err("Choose only exact locally reviewed eligible Packagist packages".into());
    }
    if request.public_nested_npm && inspection.nested_npm_roots.is_empty() {
        return Err("No tracked nested Node project was found for this branch".into());
    }
    if request.public_npm && !root_public {
        return Err("Root npm lookup requires a root package.json".into());
    }
    if request
        .public_yarn_packages
        .iter()
        .any(|n| !inspection.yarn_candidates.contains(n))
    {
        return Err("Choose only exact locally reviewed eligible yarn packages".into());
    }
    if request
        .public_bun_packages
        .iter()
        .any(|n| !inspection.bun_candidates.contains(n))
    {
        return Err("Choose only exact locally reviewed eligible bun packages".into());
    }
    if request
        .public_nuget_packages
        .iter()
        .any(|n| !inspection.nuget_candidates.contains(n))
    {
        return Err("Choose only exact locally reviewed eligible nuget packages".into());
    }
    let branch = inspection.selected_branch.clone().ok_or("Branch missing")?;
    let input = Input {
        id: request.project_id,
        name: request.name,
        repo: inspection.repo.clone(),
        default_branch: branch.clone(),
        branches: vec![branch],
        public_npm: request.public_npm,
        allowed_scopes: request.allowed_scopes,
        public_composer_packages: request.public_composer_packages,
        public_yarn_packages: request.public_yarn_packages,
        public_bun_packages: request.public_bun_packages,
        public_nuget_packages: request.public_nuget_packages,
        public_nested_npm: request.public_nested_npm,
        notifications: request.notifications,
    };
    project::validate_draft_input(&input)?;
    let previous = store.named_get::<Profile>("projects", &input.id)?;
    if previous.is_some() != request.replace {
        return Err("Project registration or replacement does not match existing state".into());
    }
    let draft = Draft {
        inspection,
        input,
        automatic_check: request.automatic_check,
        interval_hours: request.interval_hours,
        replace: request.replace,
        created_at_ms: approval::now_ms()?,
        previous_project_digest: previous.map(|(d, _)| d),
    };
    let id = store.put(crate::state::SETUP_DRAFTS, &draft)?;
    Ok((id, draft))
}
pub fn get(store: &Store, id: &str) -> Result<Draft> {
    store.get(crate::state::SETUP_DRAFTS, id)
}
/// Local interactive CLI/portal confirmation only. Do not expose as an MCP tool.
pub fn confirm(store: &Store, id: &str, confirmation: &str) -> Result<SetupResult> {
    let d = get(store, id)?;
    if confirmation != format!("CONFIGURE {}", &id[..12]) {
        return Err("Setup confirmation phrase mismatch".into());
    }
    let _lease = store.operation_lease("projects", &d.input.id)?;
    let current = inspect(Some(&d.input.repo), None, Some(&d.input.default_branch))?;
    if current.status != "valid"
        || current.commit != d.inspection.commit
        || current.framework != d.inspection.framework
        || current.ecosystem != d.inspection.ecosystem
        || d.input
            .public_composer_packages
            .iter()
            .any(|name| !current.composer_candidates.contains(name))
        || d.input.public_nested_npm && current.nested_npm_roots.is_empty()
        || d.input
            .public_yarn_packages
            .iter()
            .any(|n| !current.yarn_candidates.contains(n))
        || d.input
            .public_bun_packages
            .iter()
            .any(|n| !current.bun_candidates.contains(n))
        || d.input
            .public_nuget_packages
            .iter()
            .any(|n| !current.nuget_candidates.contains(n))
    {
        return Err("Repository or selected branch changed after preview; review again".into());
    }
    let previous = store.named_get::<Profile>("projects", &d.input.id)?;
    if previous.as_ref().map(|(d, _)| d) != d.previous_project_digest.as_ref() {
        return Err("Project configuration changed after preview".into());
    }
    let project_id = d.input.id.clone();
    let (binding, p) = project::save_expected(
        store,
        d.input,
        d.replace,
        &format!(
            "{} PROJECT {project_id}",
            if d.replace { "REPLACE" } else { "REGISTER" }
        ),
        Some(d.previous_project_digest.as_deref()),
    )?;
    let schedule = scheduler::configure(
        store,
        &project_id,
        scheduler::Configure {
            enabled: d.automatic_check,
            branch: Some(&p.default_branch),
            interval_hours: d.interval_hours,
            expected_project_digest: Some(&binding.digest),
            confirmation: &format!("SAVE SCHEDULE {project_id}"),
        },
    ).map_err(|e| format!("Project saved; schedule setup failed: {e}. Configure the schedule explicitly before enabling the worker."))?;
    Ok(SetupResult {
        project: p,
        schedule,
    })
}
