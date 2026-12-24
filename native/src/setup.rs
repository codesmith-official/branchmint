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
    let (commit, framework, ecosystem, public_candidates) = if status == "valid" {
        let report = scan::scan(
            &context.repo,
            selected.as_deref().ok_or("Branch required")?,
            false,
            Lookup::None,
        )?;
        let candidates: std::collections::BTreeSet<_> = report
            .rows
            .iter()
            .filter(|r| {
                r.locked.is_some()
                    && (r.registry_evidence == "implicit_pnpm"
                        || r.registry_evidence == "public_npm"
                            && r.name.as_deref().is_some_and(|n| n.starts_with('@')))
            })
            .filter_map(|r| r.name.clone())
            .collect();
        (
            Some(report.scope.commit),
            Some(report.framework),
            Some(report.ecosystem),
            candidates.into_iter().collect(),
        )
    } else {
        (None, None, None, Vec::new())
    };
    Ok(Inspection {
        repo: context.repo,
        current_branch: context.branch,
        selected_branch: selected,
        branches: context.branches,
        commit,
        framework,
        ecosystem,
        status: status.into(),
        public_candidates,
    })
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
    if request.automatic_check && !request.public_npm {
        return Err("Automatic checks require explicit public npm permission".into());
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
