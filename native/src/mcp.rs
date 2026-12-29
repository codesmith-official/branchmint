//! Native local stdio MCP. Only explicit launch scope and locally registered
//! projects are visible. Drafts are not approvals or permission to execute.
use crate::{
    Result as NativeResult,
    approval::{self, Plan, Selection, StoredScan},
    compatibility, impact, project, repository,
    resolution::PreparedRun,
    setup,
    state::{self, Store},
};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

type Reply = std::result::Result<String, String>;
fn reply(v: NativeResult<Value>) -> Reply {
    let value = v.map_err(|e| e.to_string())?;
    let text = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    if text.len() > 256_000 {
        return Err("Result exceeds chat limit; request a smaller page".into());
    }
    Ok(text)
}
#[derive(Clone)]
pub struct Server {
    store: Store,
    workspace: Option<PathBuf>,
    projects: BTreeMap<String, project::Binding>,
    tool_router: ToolRouter<Self>,
    host_workspace: bool,
    portal: Arc<tokio::sync::OnceCell<crate::portal::ChatPortal>>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalRequest {
    draft_id: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectRequest {
    repo: Option<String>,
    branch: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReportRequest {
    project_id: String,
    branch: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    group: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageRequest {
    scan_id: String,
    offset: Option<usize>,
    limit: Option<usize>,
    group: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetupRequest {
    project_id: String,
    name: String,
    repo: Option<String>,
    branch: Option<String>,
    automatic_check: bool,
    interval_hours: u16,
    public_npm: bool,
    #[serde(default)]
    allowed_scopes: Vec<String>,
    #[serde(default)]
    public_composer_packages: Vec<String>,
    #[serde(default)]
    public_yarn_packages: Vec<String>,
    #[serde(default)]
    public_bun_packages: Vec<String>,
    #[serde(default)]
    public_nuget_packages: Vec<String>,
    #[serde(default)]
    public_nested_npm: bool,
    #[serde(default)]
    replace: bool,
    /// preserve, disabled, global-copy or custom. No credentials accepted.
    notification_mode: Option<String>,
    notification_settings: Option<crate::notification_settings::Settings>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PackageTarget {
    id: String,
    target: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanRequest {
    scan_id: String,
    selections: Vec<PackageTarget>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanId {
    plan_id: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunId {
    run_id: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    path: String,
    package: String,
    before_hash: String,
    replacement: String,
    reason: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RepairRequest {
    run_id: String,
    edits: Vec<Edit>,
}
impl Server {
    pub fn new(store: Store, workspace: Option<&Path>, projects: &[String]) -> NativeResult<Self> {
        let workspace = workspace
            .map(repository::current_workspace)
            .transpose()?
            .map(|w| w.repo);
        let projects = projects
            .iter()
            .map(|id| Ok((id.clone(), project::get(&store, id)?.0)))
            .collect::<NativeResult<BTreeMap<_, _>>>()?;
        if workspace.is_none() && projects.is_empty() {
            return Err("Launch with a locally authorized workspace or project ID".into());
        }
        Ok(Self {
            store,
            workspace,
            projects,
            tool_router: Self::tool_router(),
            host_workspace: false,
            portal: Arc::new(tokio::sync::OnceCell::new()),
        })
    }
    fn new_host(store: Store, workspace: Option<PathBuf>) -> Self {
        Self {
            store,
            workspace,
            projects: BTreeMap::new(),
            tool_router: Self::tool_router(),
            host_workspace: true,
            portal: Arc::new(tokio::sync::OnceCell::new()),
        }
    }
    fn profile(&self, id: &str) -> NativeResult<(project::Binding, project::Profile)> {
        if self.host_workspace {
            let current = project::get(&self.store, id)?;
            if self.workspace.as_ref() == Some(&current.1.repo) {
                return Ok(current);
            }
            return Err("Project is outside the locally authorized host workspace".into());
        }
        let allowed = self
            .projects
            .get(id)
            .ok_or("Project is outside this local MCP session's authorized scope")?;
        let (current, p) = project::get(&self.store, id)?;
        if current != *allowed {
            return Err("Project settings changed; restart the local MCP session".into());
        }
        Ok((current, p))
    }
    fn inspect_root(&self, supplied: Option<&str>) -> NativeResult<PathBuf> {
        if let Some(path) = supplied {
            let root = dunce::canonicalize(Path::new(path))?;
            if self.workspace.as_ref() == Some(&root) {
                return Ok(root);
            }
            for id in self.projects.keys() {
                if self.profile(id)?.1.repo == root {
                    return Ok(root);
                }
            }
            return Err("Repository not authorized in this local MCP session. Select the exact path in BranchMint locally first.".into());
        }
        self.workspace.clone().ok_or(
            "Current workspace not supplied by host; specify an authorized repository path".into(),
        )
    }
    fn ensure_scope(
        &self,
        binding: Option<&project::Binding>,
        scope: &repository::Scope,
    ) -> NativeResult<()> {
        let b = binding
            .ok_or("Only a registered project report is available through this MCP session")?;
        let (current, p) = self.profile(&b.id)?;
        if current != *b || p.repo != scope.repo || !p.branches.contains(&scope.branch) {
            return Err("Report is outside authorized project/branch".into());
        }
        Ok(())
    }
    fn scan(&self, id: &str) -> NativeResult<StoredScan> {
        let s: StoredScan = self.store.get(state::SCANS, id)?;
        self.ensure_scope(s.report.project.as_ref(), &s.report.scope)?;
        Ok(s)
    }
    fn plan(&self, id: &str) -> NativeResult<Plan> {
        let p: Plan = self.store.get(state::PLANS, id)?;
        if p.local_npm.is_some() {
            return Err("Local registry plans are only available in the human portal".into());
        }
        self.ensure_scope(p.project.as_ref(), &p.scope)?;
        Ok(p)
    }
    fn run(&self, id: &str) -> NativeResult<PreparedRun> {
        let r: PreparedRun = self.store.get(state::RUNS, id)?;
        self.plan(&r.plan_id)?;
        Ok(r)
    }
}
fn page(
    id: &str,
    stored: &StoredScan,
    offset: Option<usize>,
    limit: Option<usize>,
    group: Option<&str>,
) -> NativeResult<Value> {
    let r = &stored.report;
    let offset = offset.unwrap_or(0);
    let limit = limit.unwrap_or(20);
    if !(1..=200).contains(&limit) {
        return Err("Invalid pagination".into());
    }
    let mut groups = Vec::new();
    if r.root_node {
        groups.push(json!({"id":"root-node","root":".","ecosystem":r.ecosystem,"framework":r.framework,"summary":r.summary,"complete":r.root_complete(),"reportOnly":r.ecosystem!="npm"}));
    }
    for g in &r.composer_reports {
        groups.push(json!({"id":format!("composer:{}",g.root),"root":g.root,"ecosystem":g.ecosystem,"framework":g.framework,"summary":g.summary,"complete":g.complete,"reportOnly":true}));
    }
    for g in &r.nuget_reports {
        groups.push(json!({"id":format!("nuget:{}",g.root),"root":g.root,"ecosystem":g.ecosystem,"framework":g.framework,"summary":g.summary,"complete":g.complete,"reportOnly":true}));
    }
    for g in &r.nested_npm_reports {
        groups.push(json!({"id":format!("nested-node:{}",g.root),"root":g.root,"ecosystem":g.ecosystem,"framework":g.framework,"summary":g.summary,"complete":g.complete,"reportOnly":true}));
    }
    let selected = group
        .or_else(|| groups.first().and_then(|g| g["id"].as_str()))
        .ok_or("No report group")?;
    let selected_meta = groups
        .iter()
        .find(|g| g["id"].as_str() == Some(selected))
        .ok_or("Unknown report group")?;
    fn sliced<T: serde::Serialize>(
        rows: &[T],
        offset: usize,
        limit: usize,
    ) -> NativeResult<(Value, Option<usize>)> {
        if offset > rows.len() {
            return Err("Invalid pagination".into());
        }
        let end = offset.saturating_add(limit).min(rows.len());
        Ok((
            serde_json::to_value(&rows[offset..end])?,
            (end < rows.len()).then_some(end),
        ))
    }
    let (rows, next, warnings) = if selected == "root-node" && r.root_node {
        let (rows, next) = sliced(&r.rows, offset, limit)?;
        (rows, next, &r.warnings)
    } else if let Some(g) = r
        .composer_reports
        .iter()
        .find(|g| format!("composer:{}", g.root) == selected)
    {
        let (rows, next) = sliced(&g.rows, offset, limit)?;
        (rows, next, &g.warnings)
    } else if let Some(g) = r
        .nuget_reports
        .iter()
        .find(|g| format!("nuget:{}", g.root) == selected)
    {
        let (rows, next) = sliced(&g.rows, offset, limit)?;
        (rows, next, &g.warnings)
    } else if let Some(g) = r
        .nested_npm_reports
        .iter()
        .find(|g| format!("nested-node:{}", g.root) == selected)
    {
        let (rows, next) = sliced(&g.rows, offset, limit)?;
        (rows, next, &g.warnings)
    } else {
        return Err("Unknown report group".into());
    };
    Ok(
        json!({"scanId":id,"projectId":r.project.as_ref().map(|b| &b.id),"branch":r.scope.branch,"commit":r.scope.commit,"checkedAtMs":stored.created_at_ms,"framework":selected_meta["framework"],"ecosystem":selected_meta["ecosystem"],"mode":r.mode,"complete":r.complete(),"groupComplete":selected_meta["complete"],"workingTreeDirtyAtScan":r.scope.dirty,"group":selected,"groups":groups,"summary":selected_meta["summary"],"overallSummary":r.aggregate_counts(),"coverageWarnings":r.coverage_warnings,"warnings":warnings,"rows":rows,"nextOffset":next}),
    )
}
#[tool_router(router=tool_router)]
impl Server {
    #[tool(
        description = "List locally authorized BranchMint project IDs and exact configured branches. No credentials or notification destinations."
    )]
    fn list_projects(&self) -> Reply {
        reply((|| {
            let mut projects = vec![];
            let ids: Vec<String> = if self.host_workspace {
                project::list(&self.store)?
                    .into_iter()
                    .filter(|(_, p)| self.workspace.as_ref() == Some(&p.repo))
                    .map(|(binding, _)| binding.id)
                    .collect()
            } else {
                self.projects.keys().cloned().collect()
            };
            for id in &ids {
                let (_, p) = self.profile(id)?;
                projects.push(json!({"id":p.id,"name":p.name,"repo":p.repo,"defaultBranch":p.default_branch,"branches":p.branches}));
            }
            Ok(json!({"projects":projects}))
        })())
    }
    #[tool(
        description = "Start the local BranchMint browser portal and return a clickable loopback link. Optionally open an exact previously drafted setup for human review. No confirmation, package changes or messages are sent."
    )]
    async fn open_branchmint(&self, Parameters(r): Parameters<PortalRequest>) -> Reply {
        let result: NativeResult<Value> = async {
            if let Some(id) = r.draft_id.as_deref() {
                let draft = setup::get(&self.store, id)?;
                let repo = draft.input.repo.to_str().ok_or("Repository path unavailable")?;
                self.inspect_root(Some(repo))?;
            }
            let exe = std::env::current_exe()?;
            let root = exe.parent().and_then(Path::parent).ok_or("Packaged BranchMint directory missing")?;
            let assets = root.join("apps").join("portal").join("dist");
            let portal = self.portal.get_or_try_init(|| crate::portal::start_chat(self.store.clone(), &assets)).await?;
            let link = portal.open(r.draft_id.as_deref(), self.workspace.as_deref())?;
            Ok(json!({"url":link,"message":"Open this link on the same computer in the default browser. A secure local tab was also opened. Review and confirm in BranchMint; no terminal or MCP configuration is needed.","requiresLocalConfirmation":true}))
        }.await;
        reply(result)
    }
    #[tool(
        description = "Inspect exact local Git repository and branch or current authorized workspace (this repo/this branch). No branch switching or creation."
    )]
    fn inspect_workspace(&self, Parameters(r): Parameters<InspectRequest>) -> Reply {
        reply((|| {
            let root = self.inspect_root(r.repo.as_deref())?;
            Ok(serde_json::to_value(setup::inspect(
                Some(&root),
                None,
                r.branch.as_deref(),
            )?)?)
        })())
    }
    #[tool(
        description = "List exact local branches of the authorized workspace. Missing branch is an error, never create or switch."
    )]
    fn list_local_branches(&self, Parameters(r): Parameters<InspectRequest>) -> Reply {
        reply((|| {
            let root = self.inspect_root(r.repo.as_deref())?;
            Ok(json!({"repo":root,"branches":repository::branches(&root)?}))
        })())
    }
    #[tool(
        description = "Draft setup for a locally authorized path/current workspace. Requires reviewed registry choices: root public npm, separately nested npm, exact Packagist, Yarn, Bun, and NuGet public package names. No lookup permission inferred. No project registration or scheduler mutation until user confirms locally."
    )]
    fn draft_project_setup(&self, Parameters(r): Parameters<SetupRequest>) -> Reply {
        reply((|| {
            let root = self.inspect_root(r.repo.as_deref())?;
            if r.replace {
                self.profile(&r.project_id)?;
            }
            let notifications =
                match (
                    r.notification_mode.as_deref().unwrap_or("preserve"),
                    r.notification_settings,
                ) {
                    ("preserve", None) => None,
                    ("disabled", None) => {
                        Some(crate::notification_settings::ProjectNotifications::default())
                    }
                    ("global-copy", None) => {
                        Some(crate::notification_settings::copy_defaults(&self.store)?)
                    }
                    ("custom", Some(value)) => {
                        Some(crate::notification_settings::ProjectNotifications {
                            source: "custom".into(),
                            settings: value,
                            copied_from: None,
                        })
                    }
                    _ => return Err(
                        "Choose preserve, disabled, global-copy or custom notification settings"
                            .into(),
                    ),
                };
            let (id, d) = setup::draft(
                &self.store,
                setup::Request {
                    project_id: r.project_id,
                    name: r.name,
                    repo: Some(root),
                    workspace: None,
                    branch: r.branch,
                    automatic_check: r.automatic_check,
                    interval_hours: r.interval_hours,
                    public_npm: r.public_npm,
                    allowed_scopes: r.allowed_scopes,
                    public_composer_packages: r.public_composer_packages,
                    public_yarn_packages: r.public_yarn_packages,
                    public_bun_packages: r.public_bun_packages,
                    public_nuget_packages: r.public_nuget_packages,
                    public_nested_npm: r.public_nested_npm,
                    notifications,
                    replace: r.replace,
                },
            )?;
            Ok(
                json!({"draftId":id,"inspection":d.inspection,"projectId":d.input.id,"automaticCheck":d.automatic_check,"intervalHours":d.interval_hours,"publicNpm":d.input.public_npm,"allowedScopes":d.input.allowed_scopes,"publicComposerPackages":d.input.public_composer_packages,"publicYarnPackages":d.input.public_yarn_packages,"publicBunPackages":d.input.public_bun_packages,"publicNugetPackages":d.input.public_nuget_packages,"publicNestedNpm":d.input.public_nested_npm,"requiresLocalConfirmation":true}),
            )
        })())
    }
    #[tool(
        description = "Scan exactly one saved project branch using its existing local registry permissions. Returns group summaries and one page; pass group ID to see another ecosystem/root. No package installation, edits or notification sends."
    )]
    fn scan_dependencies(&self, Parameters(r): Parameters<ReportRequest>) -> Reply {
        reply((|| {
            self.profile(&r.project_id)?;
            let (id, s) =
                project::scan_project_chat(&self.store, &r.project_id, r.branch.as_deref())?;
            self.ensure_scope(s.report.project.as_ref(), &s.report.scope)?;
            page(&id, &s, r.offset, r.limit, r.group.as_deref())
        })())
    }
    #[tool(
        description = "Read the last cached report for the chosen project and branch. Clearly labels stale/dirty/incomplete; does not start a new scan."
    )]
    fn get_latest_report(&self, Parameters(r): Parameters<ReportRequest>) -> Reply {
        reply((|| {
            self.profile(&r.project_id)?;
            let Some(l) = project::latest_report(&self.store, &r.project_id, r.branch.as_deref())?
            else {
                return Ok(json!({"status":"no_cached_report"}));
            };
            self.ensure_scope(l.stored.report.project.as_ref(), &l.stored.report.scope)?;
            let mut v = page(&l.scan_id, &l.stored, r.offset, r.limit, r.group.as_deref())?;
            v["stale"] = json!(l.stale);
            v["workingTreeDirty"] = json!(l.working_tree_dirty);
            Ok(v)
        })())
    }
    #[tool(
        description = "Read recent local check history for an authorized project and exact branch. Includes time, source, status and counts; does not scan or approve."
    )]
    fn get_check_history(&self, Parameters(r): Parameters<ReportRequest>) -> Reply {
        reply((|| {
            self.profile(&r.project_id)?;
            let (_, _, branch) = project::select(&self.store, &r.project_id, r.branch.as_deref())?;
            let entries = crate::history::entries(&self.store, &r.project_id, &branch)?;
            let offset = r.offset.unwrap_or(0).min(entries.len());
            let limit = r.limit.unwrap_or(20).clamp(1, 50);
            let end = offset.saturating_add(limit).min(entries.len());
            Ok(
                json!({"projectId":r.project_id,"branch":branch,"entries":&entries[offset..end],"nextOffset":(end<entries.len()).then_some(end),"retention":200}),
            )
        })())
    }
    #[tool(
        description = "Read a page of rows from a prior authorized scan by scan ID and optional group ID; groups are separately report-only except eligible root npm."
    )]
    fn get_scan_page(&self, Parameters(r): Parameters<PageRequest>) -> Reply {
        reply((|| {
            let s = self.scan(&r.scan_id)?;
            page(&r.scan_id, &s, r.offset, r.limit, r.group.as_deref())
        })())
    }
    #[tool(
        description = "Draft only explicitly selected package IDs and exact versions. The plan is not approval. User must review and confirm locally."
    )]
    fn create_update_plan(&self, Parameters(r): Parameters<PlanRequest>) -> Reply {
        reply((|| {
            self.scan(&r.scan_id)?;
            let selections = r
                .selections
                .into_iter()
                .map(|s| Selection {
                    id: s.id,
                    target: Some(s.target),
                })
                .collect::<Vec<_>>();
            let (id, p) = approval::create_plan(&self.store, &r.scan_id, &selections)?;
            Ok(json!({"planId":id,"plan":p,"requiresLocalConfirmation":true}))
        })())
    }
    #[tool(
        description = "Read affected source paths and approved package impact; no code mutation."
    )]
    fn inspect_update_impact(&self, Parameters(r): Parameters<PlanId>) -> Reply {
        reply((|| {
            let p = self.plan(&r.plan_id)?;
            approval::check_fresh(&self.store, &p)?;
            Ok(serde_json::to_value(impact::inspect(&p)?)?)
        })())
    }
    #[tool(
        description = "Read compatibility-check failure context of an authorized prepared run. No changes."
    )]
    fn get_compatibility_context(&self, Parameters(r): Parameters<RunId>) -> Reply {
        reply((|| {
            self.run(&r.run_id)?;
            Ok(serde_json::to_value(compatibility::context(
                &self.store,
                &r.run_id,
            )?)?)
        })())
    }
    #[tool(
        description = "Draft minimal compatibility repair only for affected package/source paths after failed checks. Must preserve business logic. No validation execution or application until locally confirmed."
    )]
    fn create_repair_candidate(&self, Parameters(r): Parameters<RepairRequest>) -> Reply {
        reply((|| {
            self.run(&r.run_id)?;
            let edits = r
                .edits
                .into_iter()
                .map(|e| compatibility::EditRequest {
                    path: e.path,
                    package: e.package,
                    before_hash: e.before_hash,
                    replacement: e.replacement,
                    reason: e.reason,
                })
                .collect::<Vec<_>>();
            let (id, c) = compatibility::create_candidate(&self.store, &r.run_id, &edits)?;
            Ok(
                json!({"candidateId":id,"runId":c.run_id,"affectedFiles":c.edits.iter().map(|e| &e.path).collect::<Vec<_>>(),"requiresLocalConfirmation":true}),
            )
        })())
    }
}
#[tool_handler(router=self.tool_router)]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions("BranchMint by CodeSmith. Natural language (English, Gujarati, Roman Gujarati, Hindi and other languages) is interpreted by the host. Resolve this repo/this branch using inspect_workspace, never guess an inaccessible path. Ask before sending public package names if the profile is not already authorized. Only show exact selected branch, checked time and freshness. Drafts never constitute approval. Human confirmation occurs in the local BranchMint browser portal; call open_branchmint and return its plain loopback link. Do not simulate confirmation or ask users to type terminal commands for ordinary setup. Never create or switch branches, send notifications, or apply updates via MCP.")
    }
}
pub async fn serve_host(store: Store, workspace: Option<PathBuf>) -> NativeResult<()> {
    let running = Server::new_host(store, workspace)
        .serve(rmcp::transport::stdio())
        .await?;
    running.waiting().await?;
    Ok(())
}
pub async fn serve(
    store: Store,
    workspace: Option<&Path>,
    projects: &[String],
) -> NativeResult<()> {
    let running = Server::new(store, workspace, projects)?
        .serve(rmcp::transport::stdio())
        .await?;
    running.waiting().await?;
    Ok(())
}
