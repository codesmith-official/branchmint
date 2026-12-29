//! Loopback-only portal. The browser is a local human confirmation surface;
//! the signed core remains the sole authority for updates and approvals.
use crate::{
    Result, approval, compatibility, ignore, notification_settings as notifications, outbox,
    project, resolution, scheduler, setup,
    state::{self, Store},
    transaction,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path as RoutePath, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone)]
struct Portal {
    store: Store,
    token: String,
    origin: String,
    host: String,
    assets: PathBuf,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    CargoFixture {
        project_id: String,
        branch: String,
        request: crate::cargo_report::native_fixture::portal_fixture::Request,
    },
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    CargoDirectFixture {
        project_id: String,
        branch: String,
        request: crate::cargo_report::native_fixture::portal_fixture::Request,
    },
    Projects,
    ProjectRemove {
        project_id: String,
        expected_digest: String,
        confirmation: String,
    },
    PickRepo,
    Inspect {
        repo: PathBuf,
        branch: Option<String>,
    },
    SetupDraft {
        request: Box<setup::Request>,
        notification_mode: Option<String>,
        notification_settings: Option<Box<notifications::Settings>>,
    },
    SetupReview {
        draft_id: String,
    },
    SetupConfirm {
        draft_id: String,
        confirmation: String,
    },
    History {
        project_id: String,
        branch: String,
    },
    HistoryDetail {
        project_id: String,
        branch: String,
        attempt_id: String,
    },
    Report {
        project_id: String,
        branch: String,
    },
    Scan {
        project_id: String,
        branch: String,
    },
    Ignore {
        project_id: String,
        scan_id: String,
        row_id: String,
        days: u8,
        undo: bool,
    },
    MixedNpmRows {
        project_id: String,
        branch: String,
        scan_id: String,
    },
    MixedNpmReview {
        project_id: String,
        branch: String,
        scan_id: String,
        selections: Vec<approval::Selection>,
    },
    MixedNpmExport {
        project_id: String,
        branch: String,
        draft_id: String,
        confirmation: String,
    },
    MixedNpmPreview {
        project_id: String,
        branch: String,
        intent_id: String,
        confirmation: String,
    },
    LocalNpmVersionsReview {
        project_id: String,
        branch: String,
        scan_id: String,
        row_ids: Vec<String>,
        confirmation: String,
    },
    LocalNpmVersions {
        project_id: String,
        branch: String,
        lookup_id: String,
        confirmation: String,
    },
    LocalNpmStatus {
        project_id: String,
        branch: String,
        run_id: String,
    },
    LocalNpmRecover {
        project_id: String,
        branch: String,
        run_id: String,
        confirmation: String,
    },
    LocalNpmCommittedScan {
        project_id: String,
        branch: String,
    },
    LocalNpmPlan {
        #[serde(default)]
        preview_only: bool,
        #[serde(default)]
        allow_unrelated_dirty: bool,
        project_id: String,
        branch: String,
        scan_id: String,
        selections: Vec<approval::Selection>,
        confirmation: String,
    },
    Plan {
        project_id: String,
        scan_id: String,
        selections: Vec<approval::Selection>,
    },
    Approve {
        project_id: String,
        plan_id: String,
        confirmation: String,
    },
    Prepare {
        project_id: String,
        plan_id: String,
        receipt_id: String,
        confirmation: String,
    },
    Apply {
        project_id: String,
        run_id: String,
        worktree: PathBuf,
        confirmation: String,
    },
    RepairContext {
        project_id: String,
        run_id: String,
    },
    RepairDiff {
        project_id: String,
        run_id: String,
        candidate_id: String,
    },
    RepairValidate {
        project_id: String,
        run_id: String,
        candidate_id: String,
        confirmation: String,
    },
    RepairApply {
        project_id: String,
        run_id: String,
        repair_id: String,
        worktree: PathBuf,
        confirmation: String,
    },
    UpgradeReadiness,
    UpgradeOperationStatus {
        project_id: String,
        branch: String,
    },
    UpgradeOperationRetire {
        project_id: String,
        branch: String,
        operation_id: String,
        confirmation: String,
    },
    UpgradeRuntimePreview {
        project_id: String,
        branch: String,
        intent_id: String,
    },
    UpgradeDraft {
        project_id: String,
        branch: String,
        scan_id: String,
        adapter: crate::upgrade::Adapter,
        selections: Vec<approval::Selection>,
    },
    UpgradePrepare {
        project_id: String,
        branch: String,
        intent_id: String,
        confirmation: String,
        runtime_fingerprint: String,
        runtime_confirmation: String,
        trusted_checks_confirmation: Option<String>,
    },
    UpgradeIntentStatus {
        project_id: String,
        branch: String,
        intent_id: String,
    },
    UpgradeCandidateApprove {
        project_id: String,
        branch: String,
        candidate_id: String,
        confirmation: String,
    },
    UpgradeApply {
        project_id: String,
        branch: String,
        candidate_id: String,
        receipt_id: String,
        confirmation: String,
    },
    UpgradeCandidateStatus {
        project_id: String,
        branch: String,
        candidate_id: String,
    },
    UpgradeReopen {
        project_id: String,
        branch: String,
        candidate_id: String,
    },
    UpgradeRecover {
        project_id: String,
        branch: String,
        receipt_id: String,
        confirmation: String,
    },
    PluginReleaseStatus,
    PluginReleaseSet {
        enabled: bool,
        confirmation: String,
    },
    PluginReleaseSchedule {
        enabled: bool,
        interval_hours: u16,
        confirmation: String,
    },
    PluginReleaseAcknowledge {
        version: String,
    },
    PluginReleaseCheck,
    StartupStatus,
    StartupConfigure {
        enabled: bool,
        expected_name: String,
        confirmation: String,
    },
    StartupControl {
        operation: String,
        expected_name: String,
        confirmation: String,
    },
    GlobalNotifications,
    SaveGlobalNotifications {
        settings: notifications::Settings,
        confirmation: String,
    },
    NotificationPreview {
        project_id: String,
    },
    ScheduleStatus {
        project_id: String,
    },
    ConnectionStatus {
        project_id: String,
    },
    ConnectionSave {
        project_id: String,
        reference: String,
        secret: String,
        confirmation: String,
    },
    TestEmail {
        project_id: String,
        reference: String,
        confirmation: String,
    },
    AutoDeliveryPreview {
        project_id: String,
    },
    AutoDeliverySave {
        project_id: String,
        enabled: bool,
        project_digest: String,
        config_digest: String,
        confirmation: String,
    },
}
fn project_scan(store: &Store, project_id: &str, scan_id: &str) -> Result<approval::StoredScan> {
    let (binding, profile) = project::get(store, project_id)?;
    let scan: approval::StoredScan = store.get(state::SCANS, scan_id)?;
    let report = &scan.report;
    if report.project.as_ref() != Some(&binding) || report.scope.repo != profile.repo {
        return Err("Report does not belong to the selected current project".into());
    }
    project::verify_binding(
        store,
        report.project.as_ref(),
        &report.scope.repo,
        &report.scope.branch,
        &report.registry,
        &report.allowed_scopes,
    )?;
    Ok(scan)
}
fn project_plan(store: &Store, project_id: &str, plan_id: &str) -> Result<approval::Plan> {
    let plan: approval::Plan = store.get(state::PLANS, plan_id)?;
    project_scan(store, project_id, &plan.scan_id)?;
    approval::check_fresh(store, &plan)?;
    Ok(plan)
}
fn run_for(store: &Store, project_id: &str, run_id: &str) -> Result<resolution::PreparedRun> {
    let run: resolution::PreparedRun = store.get(state::RUNS, run_id)?;
    project_plan(store, project_id, &run.plan_id)?;
    Ok(run)
}
fn candidate_for(store: &Store, project_id: &str, id: &str, expected_run: &str) -> Result<()> {
    let c: compatibility::Candidate = store.get(state::REPAIR_CANDIDATES, id)?;
    if c.run_id != expected_run {
        return Err("Repair candidate belongs to another run".into());
    }
    run_for(store, project_id, &c.run_id)?;
    Ok(())
}
fn repair_for(store: &Store, project_id: &str, id: &str, expected_run: &str) -> Result<()> {
    let r: compatibility::RepairResult = store.get(state::REPAIRS, id)?;
    if r.run_id != expected_run {
        return Err("Repair result belongs to another run".into());
    }
    candidate_for(store, project_id, &r.candidate_id, expected_run)?;
    Ok(())
}
fn report_view(store: &Store, latest: project::LatestReport) -> Result<Value> {
    let ignored = ignore::list_at(store, &latest.stored.report, approval::now_ms()?)?;
    let upgrade_scope = crate::upgrade::portal_flow::report_scope(
        store,
        &latest.scan_id,
        &latest.stored.report,
        !latest.stale && !latest.working_tree_dirty && latest.complete,
    );
    let availability = approval::local_availability(
        store,
        &latest.stored,
        !latest.stale && !latest.working_tree_dirty,
    );
    Ok(
        json!({"localNpmAvailability":availability,"scanId":latest.scan_id,"stored":latest.stored,"stale":latest.stale,"workingTreeDirty":latest.working_tree_dirty,"complete":latest.complete,"ignored":ignored,"upgradeReadiness":crate::upgrade::readiness(),"upgradeScope":upgrade_scope}),
    )
}
fn perform(store: &Store, request: Action) -> Result<Value> {
    match request {
        #[cfg(all(test, target_os = "linux", target_arch="x86_64"))]
        Action::CargoFixture { project_id, branch, request } => crate::cargo_report::native_fixture::portal_fixture::perform(crate::cargo_report::native_fixture::portal_fixture::Mode::Captured,store,&project_id,&branch,request),
        #[cfg(all(test, target_os = "linux", target_arch="x86_64"))]
        Action::CargoDirectFixture { project_id, branch, request } => crate::cargo_report::native_fixture::portal_fixture::perform(crate::cargo_report::native_fixture::portal_fixture::Mode::Direct,store,&project_id,&branch,request),
        Action::UpgradeReadiness => Ok(crate::upgrade::readiness()),
        Action::UpgradeOperationStatus { project_id, branch } => {
            crate::upgrade::portal_flow::operation_status(store, &project_id, &branch)
        }
        Action::UpgradeOperationRetire {
            project_id,
            branch,
            operation_id,
            confirmation,
        } => crate::upgrade::portal_flow::operation_retire(
            store,
            &project_id,
            &branch,
            &operation_id,
            &confirmation,
        ),
        Action::UpgradeRuntimePreview {
            project_id,
            branch,
            intent_id,
        } => {
            let identity = crate::upgrade::portal_flow::runtime_preview(
                store,
                &project_id,
                &branch,
                &intent_id,
            )?;
            let fingerprint = identity.fingerprint()?;
            Ok(json!({"identity":identity,"fingerprint":fingerprint,
                "notice":"This is the exact installed local runtime identity, not verified publisher trust. No command or network lookup has run. Changed identity requires explicit new approval."}))
        }
        Action::UpgradeDraft {
            project_id,
            branch,
            scan_id,
            adapter,
            selections,
        } => {
            if !crate::upgrade::portal_adapter_enabled(adapter) {
                return Err(
                    "This manager is report-only until runtime qualification passes".into(),
                );
            }
            let signed: approval::StoredScan = store.get(state::SCANS, &scan_id)?;
            if signed.report.scope.branch != branch
                || signed.report.project.as_ref().map(|p| p.id.as_str())
                    != Some(project_id.as_str())
            {
                return Err("Report does not belong to selected project and branch".into());
            }
            let branch_guard =
                crate::upgrade::portal_flow::BranchLease::acquire(store, &project_id, &branch)?;
            branch_guard.ensure_start(store, &scan_id)?;
            let _project = store.operation_lease("projects", &project_id)?;
            let scan = project_scan(store, &project_id, &scan_id)?;
            if scan.report.scope.branch != branch {
                return Err("Report does not belong to selected branch".into());
            }
            let eligible =
                crate::upgrade::portal_flow::report_scope(store, &scan_id, &scan.report, true)
                    .is_some_and(|scope| {
                        scope["eligible"] == true && scope["adapter"] == serde_json::json!(adapter)
                    });
            if !eligible {
                return Err("Report-specific upgrade scope is not qualified".into());
            }
            let (id, intent) = branch_guard.record_draft(store, &scan_id, adapter, &selections)?;
            Ok(json!({"intentId":id,"intent":intent}))
        }
        Action::UpgradePrepare {
            project_id,
            branch,
            intent_id,
            confirmation,
            runtime_fingerprint,
            runtime_confirmation,
            trusted_checks_confirmation,
        } => crate::upgrade::portal_flow::prepare(
            store,
            crate::upgrade::portal_flow::PrepareRequest {
                project_id,
                branch,
                intent_id,
                confirmation,
                runtime_fingerprint,
                runtime_confirmation,
                trusted_checks_confirmation,
            },
        ),
        Action::UpgradeIntentStatus {
            project_id,
            branch,
            intent_id,
        } => crate::upgrade::portal_flow::intent_status(store, &project_id, &branch, &intent_id),
        Action::UpgradeCandidateApprove {
            project_id,
            branch,
            candidate_id,
            confirmation,
        } => crate::upgrade::portal_flow::approve(
            store,
            &project_id,
            &branch,
            &candidate_id,
            &confirmation,
        ),
        Action::UpgradeApply {
            project_id,
            branch,
            candidate_id,
            receipt_id,
            confirmation,
        } => crate::upgrade::portal_flow::apply(
            store,
            &project_id,
            &branch,
            &candidate_id,
            &receipt_id,
            &confirmation,
        ),
        Action::UpgradeCandidateStatus {
            project_id,
            branch,
            candidate_id,
        } => crate::upgrade::portal_flow::candidate_status(
            store,
            &project_id,
            &branch,
            &candidate_id,
        ),
        Action::UpgradeReopen {
            project_id,
            branch,
            candidate_id,
        } => crate::upgrade::prepared_view(store, &project_id, &branch, &candidate_id),
        Action::UpgradeRecover {
            project_id,
            branch,
            receipt_id,
            confirmation,
        } => {
            // Original signed recovery survives retirement/re-registration,
            // but serialize against new local branch operations.
            let _branch =
                crate::upgrade::portal_flow::BranchLease::acquire(store, &project_id, &branch)?;
            crate::upgrade::transaction::recover_for_project(
                store,
                &project_id,
                &branch,
                &receipt_id,
                &confirmation,
            )?;
            Ok(json!({"status":"recovered_local"}))
        }
        Action::Projects => {
            let mut items = vec![];
            for (binding, profile) in project::list(store)? {
                let schedule = scheduler::get(store, &profile.id)?.map(|(_, s)| s);
                items.push(
                    json!({"profile":profile,"schedule":schedule,"bindingDigest":binding.digest}),
                );
            }
            Ok(json!(items))
        }
        Action::ProjectRemove {
            project_id,
            expected_digest,
            confirmation,
        } => {
            project::remove_expected(store, &project_id, &expected_digest, &confirmation)?;
            Ok(json!({"removed":true}))
        }
        Action::PickRepo => Ok(json!({"path":crate::portal_picker::pick()?})),
        Action::Inspect { repo, branch } => Ok(serde_json::to_value(setup::inspect(
            Some(&repo),
            None,
            branch.as_deref(),
        )?)?),
        Action::SetupDraft {
            mut request,
            notification_mode,
            notification_settings,
        } => {
            if request.notifications.is_some() {
                return Err("Use the explicit portal notification mode".into());
            }
            request.notifications = match (
                notification_mode.as_deref().unwrap_or("preserve"),
                notification_settings,
            ) {
                ("preserve", None) => None,
                ("disabled", None) => Some(notifications::ProjectNotifications::default()),
                ("global-copy", None) => Some(notifications::copy_defaults(store)?),
                ("custom", Some(settings)) => Some(notifications::ProjectNotifications {
                    source: "custom".into(),
                    settings: *settings,
                    copied_from: None,
                }),
                _ => return Err("Choose valid notification settings".into()),
            };
            let (draft_id, draft) = setup::draft(store, *request)?;
            Ok(json!({"draftId":draft_id,"draft":draft}))
        }
        Action::SetupReview { draft_id } => {
            Ok(json!({"draftId":draft_id,"draft":setup::get(store, &draft_id)?}))
        }
        Action::SetupConfirm {
            draft_id,
            confirmation,
        } => Ok(serde_json::to_value(setup::confirm(
            store,
            &draft_id,
            &confirmation,
        )?)?),
        Action::History { project_id, branch } => Ok(
            json!({"entries":crate::history::entries(store,&project_id,&branch)?,"retention":200}),
        ),
        Action::HistoryDetail {
            project_id,
            branch,
            attempt_id,
        } => {
            let (entry, stored) = crate::history::detail(store, &project_id, &branch, &attempt_id)?;
            Ok(json!({"entry":entry,"stored":stored}))
        }
        Action::Report { project_id, branch } => {
            let latest = project::latest_report(store, &project_id, Some(&branch))?;
            latest
                .map(|r| report_view(store, r))
                .transpose()
                .map(|v| v.unwrap_or(Value::Null))
        }
        Action::Scan { project_id, branch } => {
            let (binding, profile, selected) = project::select(store, &project_id, Some(&branch))?;
            if let Ok(scope) = crate::repository::scope(&profile.repo, &selected)
                && scope.dirty
                && scope.checked_out.as_deref() == Some(selected.as_str())
            {
                let _lease = store.operation_lease("projects", &project_id)?;
                if project::get(store, &project_id)?.0 != binding {
                    return Err(
                        "Project changed before read-only inspection; refresh project".into(),
                    );
                }
                let started = approval::now_ms()?;
                let registry = crate::registry::PublicRegistry::default();
                let fetch = |name: &str| registry.fetch(name);
                let mut report =
                    match project::scan_profile(&profile, &selected, true, &fetch, true) {
                        Ok(report) => report,
                        Err(error) => {
                            crate::history::record(
                                store,
                                &binding,
                                &profile.repo,
                                &selected,
                                crate::history::Attempt {
                                    source: "working-tree",
                                    status: "failed",
                                    started,
                                    finished: approval::now_ms()?,
                                    report: None,
                                    reason: Some("Working-tree inspection failed"),
                                },
                            )?;
                            return Err(error);
                        }
                    };
                report.project = Some(binding.clone());
                let complete = report.complete();
                let (id, stored) = approval::store_report(store, report)?;
                crate::history::record(
                    store,
                    &binding,
                    &profile.repo,
                    &selected,
                    crate::history::Attempt {
                        source: "working-tree",
                        status: if complete { "completed" } else { "incomplete" },
                        started,
                        finished: approval::now_ms()?,
                        report: Some((&id, &stored)),
                        reason: Some("Read-only local working-tree scan"),
                    },
                )?;
                // This report has its own signed artifact but never replaces committed approval cache.
                let availability=approval::local_availability(store,&stored,false);
                return Ok(
                    json!({"localNpmAvailability":availability,"scanId":id,"stored":stored,"stale":false,"workingTreeDirty":true,"complete":complete,"ignored":[]}),
                );
            }
            let (scan_id, _) = project::scan_project(store, &project_id, Some(&branch))?;
            let latest = project::latest_report(store, &project_id, Some(&branch))?
                .ok_or("Report cache unavailable")?;
            if latest.scan_id != scan_id {
                return Err("Report changed concurrently. Refresh.".into());
            }
            // Queue local evidence only. Real delivery is separately authorized.
            let _queued = outbox::observe_scan(store, &scan_id);
            report_view(store, latest)
        }
        Action::Ignore {
            project_id,
            scan_id,
            row_id,
            days,
            undo,
        } => {
            project_scan(store, &project_id, &scan_id)?;
            Ok(json!({"ignored":ignore::change(store,&scan_id,&row_id,days,undo)?}))
        }
        Action::MixedNpmRows {
            project_id,
            branch,
            scan_id,
        } => Ok(json!(crate::mixed_npm::diagnostics(
            store,
            &scan_id,
            &project_id,
            &branch
        )?)),
        Action::MixedNpmReview {
            project_id,
            branch,
            scan_id,
            selections,
        } => Ok(json!(crate::mixed_npm::review(
            store,
            &scan_id,
            &project_id,
            &branch,
            &selections
        )?)),
        Action::MixedNpmExport {
            project_id,
            branch,
            draft_id,
            confirmation,
        } => {
            let prefix = draft_id.get(..12).ok_or("Invalid draft id")?;
            if confirmation != format!("EXPORT MIXED DRAFT {prefix}") {
                return Err("Explicit local export confirmation required".into());
            }
            let (m, l) = crate::mixed_npm::draft_bytes(store, &draft_id, &project_id, &branch)?;
            let (token, directory) = store.create_run_directory()?;
            store.write_run_artifact(&token, "package.json", &m)?;
            store.write_run_artifact(&token, "package-lock.json", &l)?;
            Ok(json!({"directory":directory,"draftId":draft_id}))
        }
        Action::MixedNpmPreview {
            project_id,
            branch,
            intent_id,
            confirmation,
        } => Ok(json!(crate::mixed_npm::preview(
            store,
            &intent_id,
            &project_id,
            &branch,
            &confirmation
        )?)),
        Action::LocalNpmVersionsReview{project_id,branch,scan_id,row_ids,confirmation}=>{
            Ok(json!(crate::local_npm_lookup::review(store,&project_id,&branch,&scan_id,&row_ids,&confirmation).map_err(|_|"Local npm version review refused; check exact current committed source, selected branch and supported registry configuration")?))
        },
        Action::LocalNpmVersions{project_id,branch,lookup_id,confirmation}=>{
            Ok(json!(crate::local_npm_lookup::check(store,&project_id,&branch,&lookup_id,&confirmation).map_err(|_|"Local npm version lookup refused or unavailable. Do not repeat a consumed request; review a fresh local lookup.")?))
        },
        Action::LocalNpmStatus {
            project_id,
            branch,
            run_id,
        } => {
            let run = run_for(store, &project_id, &run_id)?;
            let plan = project_plan(store, &project_id, &run.plan_id)?;
            if plan.local_npm.is_none() || plan.scope.branch != branch {
                return Err("Local npm run scope mismatch".into());
            }
            let (status, recovery_available) =
                transaction::local_npm_status(store, &plan, &run, &run_id)?;
            Ok(
                json!({"status":status,"runId":run_id,"planId":run.plan_id,"recoveryAvailable":recovery_available,"canApply":approval::local_can_apply(store,&plan,status),"allowUnrelatedDirty":plan.local_npm_allow_unrelated_dirty,"previewOnly":plan.local_npm_preview_only}),
            )
        }
        Action::LocalNpmRecover {
            project_id,
            branch,
            run_id,
            confirmation,
        } => {
            let run = run_for(store, &project_id, &run_id)?;
            let plan = project_plan(store, &project_id, &run.plan_id)?;
            if plan.local_npm.is_none() || plan.scope.branch != branch {
                return Err("Local npm run scope mismatch".into());
            }
            let result = transaction::recover(
                store,
                &run.plan_id,
                &run_id,
                &plan.scope.repo,
                &confirmation,
            )?;
            Ok(serde_json::to_value(result)?)
        }
        Action::LocalNpmCommittedScan{project_id,branch}=>{
            let latest=project::local_npm_committed_scan(store,&project_id,&branch).map_err(|e|crate::local_npm_config::safe_error(e.as_ref()))?;
            report_view(store,latest)
        },
        Action::LocalNpmPlan {
            preview_only,
            allow_unrelated_dirty,
            project_id,
            branch,
            scan_id,
            selections,
            confirmation,
        } => {
            if preview_only&&allow_unrelated_dirty{return Err("Conflicting local npm lanes".into())}
            if confirmation != if allow_unrelated_dirty{"REVIEW COMMITTED NPM DIRTY APPLY"}else if preview_only {"REVIEW COMMITTED NPM PREVIEW"} else {"REVIEW LOCAL NPM"} {
                return Err("Explicit local npm configuration review required".into());
            }
            let (id, plan) =
                approval::create_local_plan(store, &project_id, &branch, &scan_id, &selections,preview_only,allow_unrelated_dirty)
                    .map_err(|e| crate::local_npm_config::safe_error(e.as_ref()))?;
            Ok(json!({"planId":id,"plan":plan}))
        }
        Action::Plan {
            project_id,
            scan_id,
            selections,
        } => {
            project_scan(store, &project_id, &scan_id)?;
            let (id, plan) = approval::create_plan(store, &scan_id, &selections)?;
            Ok(json!({"planId":id,"plan":plan}))
        }
        Action::Approve {
            project_id,
            plan_id,
            confirmation,
        } => {
            project_plan(store, &project_id, &plan_id)?;
            let (id, receipt) = approval::approve(store, &plan_id, &confirmation)?;
            Ok(json!({"receiptId":id,"receipt":receipt}))
        }
        Action::Prepare {
            project_id,
            plan_id,
            receipt_id,
            confirmation,
        } => {
            let plan=project_plan(store, &project_id, &plan_id)?;
            let (id, run) =
                resolution::prepare(store, &plan_id, &receipt_id, true, Some(&confirmation))?;
            if !plan.local_npm_preview_only && run.status != "prepared" {
                let _queued = outbox::record_failure(store, &id);
            }
            Ok(json!({"runId":id,"run":run}))
        }
        Action::Apply {
            project_id,
            run_id,
            worktree,
            confirmation,
        } => {
            let run = run_for(store, &project_id, &run_id)?;
            // The portal requires passing validation, never unverified apply.
            if run.validation.state != "passed" {
                return Err("Validated preparation required".into());
            }
            let result =
                transaction::apply(store, &run.plan_id, &run_id, &worktree, &confirmation)?;
            let _queued = outbox::record_applied(store, &run.plan_id, &run_id);
            Ok(serde_json::to_value(result)?)
        }
        Action::RepairContext { project_id, run_id } => {
            run_for(store, &project_id, &run_id)?;
            Ok(serde_json::to_value(compatibility::context(
                store, &run_id,
            )?)?)
        }
        Action::RepairDiff {
            project_id,
            run_id,
            candidate_id,
        } => {
            candidate_for(store, &project_id, &candidate_id, &run_id)?;
            Ok(serde_json::to_value(compatibility::diff(
                store,
                &candidate_id,
            )?)?)
        }
        Action::RepairValidate {
            project_id,
            run_id,
            candidate_id,
            confirmation,
        } => {
            candidate_for(store, &project_id, &candidate_id, &run_id)?;
            let (id, r) = compatibility::validate(store, &candidate_id, &confirmation)?;
            Ok(json!({"repairId":id,"repair":r}))
        }
        Action::RepairApply {
            project_id,
            run_id,
            repair_id,
            worktree,
            confirmation,
        } => {
            repair_for(store, &project_id, &repair_id, &run_id)?;
            let result = transaction::apply_repair(store, &repair_id, &worktree, &confirmation)?;
            let _queued = outbox::record_repair(store, &repair_id);
            Ok(serde_json::to_value(result)?)
        }
        Action::PluginReleaseStatus => {
            Ok(serde_json::to_value(crate::release_check::status(store)?)?)
        }
        Action::PluginReleaseSet {
            enabled,
            confirmation,
        } => Ok(serde_json::to_value(crate::release_check::set_enabled(
            store,
            enabled,
            &confirmation,
        )?)?),
        Action::PluginReleaseSchedule {
            enabled,
            interval_hours,
            confirmation,
        } => Ok(serde_json::to_value(crate::release_check::set_schedule(
            store,
            enabled,
            interval_hours,
            &confirmation,
        )?)?),
        Action::PluginReleaseAcknowledge { version } => Ok(serde_json::to_value(
            crate::release_check::acknowledge(store, &version)?,
        )?),
        Action::PluginReleaseCheck => {
            Ok(serde_json::to_value(crate::release_check::check(store)?)?)
        }
        Action::StartupStatus => {
            let plan = crate::startup::plan(store.root())?;
            let status = crate::startup::manage(&plan, "status", "")?;
            Ok(
                json!({"name":plan.name,"platform":plan.platform,"executable":plan.executable,"stateDir":plan.state_dir,"status":status,"development":cfg!(debug_assertions)}),
            )
        }
        Action::StartupConfigure {
            enabled,
            expected_name,
            confirmation,
        } => {
            if cfg!(debug_assertions) {
                return Err(
                    "Use an installed optimized BranchMint binary before configuring startup"
                        .into(),
                );
            }
            let plan = crate::startup::plan(store.root())?;
            if plan.name != expected_name {
                return Err("Startup configuration changed; review again".into());
            }
            Ok(serde_json::to_value(crate::startup::manage(
                &plan,
                if enabled { "enable" } else { "disable" },
                &confirmation,
            )?)?)
        }
        Action::StartupControl {
            operation,
            expected_name,
            confirmation,
        } => {
            if cfg!(debug_assertions) {
                return Err(
                    "Use an installed optimized BranchMint binary before controlling startup"
                        .into(),
                );
            }
            if !matches!(operation.as_str(), "start" | "restart") {
                return Err("Invalid startup control action".into());
            }
            let plan = crate::startup::plan(store.root())?;
            if plan.name != expected_name || plan.platform != "linux" {
                return Err(
                    "Startup configuration changed or this action is not supported; review again"
                        .into(),
                );
            }
            Ok(serde_json::to_value(crate::startup::manage(
                &plan,
                &operation,
                &confirmation,
            )?)?)
        }
        Action::GlobalNotifications => Ok(serde_json::to_value(notifications::defaults(store)?)?),
        Action::SaveGlobalNotifications {
            settings,
            confirmation,
        } => Ok(serde_json::to_value(notifications::save_defaults(
            store,
            settings,
            &confirmation,
        )?)?),
        Action::NotificationPreview { project_id } => {
            Ok(serde_json::to_value(outbox::preview(store, &project_id)?)?)
        }
        Action::ConnectionStatus { project_id } => {
            let (_, profile) = project::get(store, &project_id)?;
            let vault = crate::vault::Vault::new(store, Arc::new(crate::vault::NativeBackend));
            let items = profile.notifications.settings.recipients.iter().map(|r| {
                let test = crate::delivery::current_email_test(store, &project_id, r, &vault)?;
                Ok(json!({"channel":r.channel,"destination":r.destination,"role":r.role,"reference":r.connection_ref,"connected":vault.ready(r),"lastTest":test}))
            }).collect::<Result<Vec<_>>>()?;
            Ok(json!(items))
        }
        Action::ConnectionSave {
            project_id,
            reference,
            secret,
            confirmation,
        } => {
            let (_, profile) = project::get(store, &project_id)?;
            let mut matches =
                profile
                    .notifications
                    .settings
                    .recipients
                    .iter()
                    .filter(|recipient| {
                        recipient.connection_ref.as_deref() == Some(reference.as_str())
                    });
            let recipient = matches
                .next()
                .ok_or("Connection is not configured for this project")?;
            if matches.next().is_some() {
                return Err("Connection reference is ambiguous".into());
            }
            let vault = crate::vault::Vault::new(store, Arc::new(crate::vault::NativeBackend));
            // Never return credentials, provider values, or storage metadata to the browser.
            vault.save(recipient, &secret, &confirmation)
                .map_err(|_| "Unable to save connection. Check the local vault, provider fields and confirmation.")?;
            Ok(json!({"connected":true}))
        }
        Action::TestEmail {
            project_id,
            reference,
            confirmation,
        } => Ok(serde_json::to_value(crate::delivery::test_email(
            store,
            &project_id,
            &reference,
            &confirmation,
        )?)?),
        Action::AutoDeliveryPreview { project_id } => {
            let (_, profile) = project::get(store, &project_id)?;
            let vault = crate::vault::Vault::new(store, Arc::new(crate::vault::NativeBackend));
            let preview = crate::auto_delivery::preview(store, &vault, &project_id)?;
            let recipients = profile
                .notifications
                .settings
                .recipients
                .iter()
                .filter(|r| {
                    outbox::recipient_key(r)
                        .is_ok_and(|key| preview.recipients.iter().any(|t| t.recipient_id == key))
                })
                .collect::<Vec<_>>();
            let policy = crate::auto_delivery::get(store, &project_id)?.map(|(_, p)| p);
            Ok(
                json!({"projectDigest":preview.project.digest,"configDigest":preview.config_digest,"recipients":recipients,"policy":policy,"events":profile.notifications.settings.events}),
            )
        }
        Action::AutoDeliverySave {
            project_id,
            enabled,
            project_digest,
            config_digest,
            confirmation,
        } => {
            let vault = crate::vault::Vault::new(store, Arc::new(crate::vault::NativeBackend));
            Ok(serde_json::to_value(crate::auto_delivery::configure(
                store,
                &vault,
                &project_id,
                crate::auto_delivery::Configure {
                    enabled,
                    confirmation: &confirmation,
                    expected_project_digest: Some(&project_digest),
                    expected_config_digest: Some(&config_digest),
                },
            )?)?)
        }
        Action::ScheduleStatus { project_id } => Ok(serde_json::to_value(
            scheduler::get(store, &project_id)?.map(|(_, s)| s),
        )?),
    }
}
fn token_equal(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}
fn allowed_request(p: &Portal, h: &HeaderMap, api: bool) -> bool {
    if h.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(p.host.as_str()) {
        return false;
    }
    if let Some(origin) = h.get(header::ORIGIN)
        && origin.to_str().ok() != Some(p.origin.as_str())
    {
        return false;
    }
    if api {
        let token = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if !token.is_some_and(|t| token_equal(t, &p.token)) {
            return false;
        }
        // Browser mutations originate at the exact local origin.
        if h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(p.origin.as_str()) {
            return false;
        }
    }
    true
}
fn security_headers(response: &mut Response) {
    let h = response.headers_mut();
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ] {
        h.insert(
            header::HeaderName::from_static(name),
            header::HeaderValue::from_static(value),
        );
    }
}
async fn gate(State(p): State<Arc<Portal>>, request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    if !allowed_request(&p, request.headers(), api) {
        let mut r = (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"Local portal request not authorized"})),
        )
            .into_response();
        security_headers(&mut r);
        return r;
    }
    let mut r = next.run(request).await;
    security_headers(&mut r);
    r
}
async fn action(State(p): State<Arc<Portal>>, Json(request): Json<Action>) -> Response {
    // These local operations may encounter untrusted process/registry or OS
    // errors. Return only a bounded action-specific category, never raw output.
    let alt_error = match &request {
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        Action::CargoFixture { .. } | Action::CargoDirectFixture { .. } => {
            Some("Isolated Cargo fixture refused; inspect signed scope and consent.")
        }
        Action::UpgradeDraft { .. } | Action::UpgradeRuntimePreview { .. } => Some(
            "Upgrade unavailable: manager qualification, selected branch, fresh report or runtime identity must be reviewed.",
        ),
        Action::UpgradePrepare { .. } => Some(
            "Preparation rejected or failed. Check current intent status; do not retry a consumed request.",
        ),
        Action::UpgradeOperationStatus { .. }
        | Action::UpgradeIntentStatus { .. }
        | Action::UpgradeCandidateStatus { .. }
        | Action::UpgradeReopen { .. } => Some(
            "Upgrade status unavailable: signed state, selected project/branch or local access could not be verified.",
        ),
        Action::UpgradeOperationRetire { .. } => Some(
            "Operation retirement refused. Check authoritative signed status and interrupted recovery first.",
        ),
        Action::UpgradeCandidateApprove { .. } => Some(
            "Candidate approval rejected or interrupted. Check its signed status; obtain a fresh review if required.",
        ),
        Action::UpgradeApply { .. } => Some(
            "Apply rejected or interrupted. Check signed candidate status and recovery before proceeding; do not retry.",
        ),
        Action::UpgradeRecover { .. } => Some(
            "Recovery refused. Check exact original branch, signed receipt and journal integrity.",
        ),
        _ => None,
    };
    let store = p.store.clone();
    match tokio::task::spawn_blocking(move || perform(&store, request)).await {
        Ok(Ok(value)) => (StatusCode::OK, Json(json!({"data":value}))).into_response(),
        Ok(Err(e)) => {
            let message = alt_error
                .map(str::to_owned)
                .unwrap_or_else(|| e.to_string().chars().take(500).collect::<String>());
            (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"Local operation failed"})),
        )
            .into_response(),
    }
}
fn asset(p: &Portal, path: &str, mime: &str) -> Response {
    let target = p.assets.join(path);
    let result = (|| -> Result<Vec<u8>> {
        let meta = fs::symlink_metadata(&target)?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4_194_304 {
            return Err("Invalid asset".into());
        }
        if !dunce::canonicalize(&target)?.starts_with(&p.assets) {
            return Err("Asset outside build directory".into());
        }
        Ok(fs::read(target)?)
    })();
    match result {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime)
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn index(State(p): State<Arc<Portal>>) -> Response {
    asset(&p, "index.html", "text/html; charset=utf-8")
}
async fn static_asset(
    State(p): State<Arc<Portal>>,
    RoutePath(name): RoutePath<String>,
) -> Response {
    if name.len() > 180
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mime = if name.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if name.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if name.ends_with(".svg") {
        "image/svg+xml"
    } else if name.ends_with(".woff2") {
        "font/woff2"
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };
    asset(&p, &format!("assets/{name}"), mime)
}
fn router(p: Arc<Portal>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/assets/{name}", get(static_asset))
        .route("/api/action", post(action))
        .layer(DefaultBodyLimit::max(1_048_576))
        .layer(middleware::from_fn_with_state(p.clone(), gate))
        .with_state(p)
}
async fn bind_portal(
    store: Store,
    assets: &Path,
) -> Result<(tokio::net::TcpListener, Arc<Portal>)> {
    let assets = dunce::canonicalize(assets)?;
    if !assets.join("index.html").is_file() {
        return Err("Build the React portal first, then supply its dist directory".into());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "Secure random generation failed")?;
    let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok((
        listener,
        Arc::new(Portal {
            store,
            token,
            origin,
            host,
            assets,
        }),
    ))
}

pub async fn serve(store: Store, assets: &Path) -> Result<()> {
    let (listener, portal) = bind_portal(store, assets).await?;
    println!(
        "Open the local BranchMint portal: {}/#{}",
        portal.origin, portal.token
    );
    axum::serve(listener, router(portal)).await?;
    Ok(())
}

/// A host-owned loopback portal. Only the operating system's browser receives
/// the bearer; the chat receives a plain local address which cannot authorize
/// an API request by itself. It lives as long as the host's MCP session.
pub struct ChatPortal {
    origin: String,
    token: String,
}

impl ChatPortal {
    fn urls(&self, draft: Option<&str>, workspace: Option<&Path>) -> Result<(String, String)> {
        let mut url = url::Url::parse(&format!("{}/", self.origin))?;
        if let Some(draft) = draft {
            url.query_pairs_mut().append_pair("draft", draft);
        } else if let Some(repo) = workspace {
            url.query_pairs_mut().append_pair(
                "repo",
                repo.to_str().ok_or("Workspace cannot be displayed")?,
            );
        }
        let public = url.to_string();
        url.set_fragment(Some(&self.token));
        Ok((public, url.to_string()))
    }
    pub fn open(&self, draft: Option<&str>, workspace: Option<&Path>) -> Result<String> {
        let (public, private) = self.urls(draft, workspace)?;
        open_browser(&private)?;
        Ok(public)
    }
}

fn open_browser(url: &str) -> Result<()> {
    use std::process::{Command, Stdio};
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        let windows =
            std::env::var_os("SystemRoot").ok_or("Windows system directory unavailable")?;
        let mut command =
            Command::new(PathBuf::from(windows).join("System32").join("rundll32.exe"));
        command
            .arg("url.dll,FileProtocolHandler")
            .creation_flags(0x08000000);
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    let mut child = command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not open the local default browser")?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

pub async fn start_chat(store: Store, assets: &Path) -> Result<ChatPortal> {
    let (listener, portal) = bind_portal(store, assets).await?;
    let handle = ChatPortal {
        origin: portal.origin.clone(),
        token: portal.token.clone(),
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(portal)).await;
    });
    Ok(handle)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "explicit owner-approved direct public Linux pnpm production action qualification"]
    #[cfg(target_os = "linux")]
    fn direct_linux_pnpm_production_actions() {
        direct_linux_node_production_actions(
            crate::upgrade::Adapter::PnpmV9,
            "pnpm9",
            "pnpm-lock.yaml",
        );
    }
    #[test]
    #[ignore = "explicit owner-approved direct public Linux Yarn Classic production action qualification"]
    #[cfg(target_os = "linux")]
    fn direct_linux_yarn_classic_production_actions() {
        direct_linux_node_production_actions(
            crate::upgrade::Adapter::YarnClassic,
            "yarn-classic",
            "yarn.lock",
        );
    }
    #[test]
    #[ignore = "explicit owner-approved direct public Linux Bun production action qualification"]
    #[cfg(target_os = "linux")]
    fn direct_linux_bun_production_actions() {
        direct_linux_node_production_actions(crate::upgrade::Adapter::BunText, "bun", "bun.lock");
    }
    #[test]
    #[ignore = "explicit owner-approved direct public Linux Berry production action qualification"]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn direct_linux_yarn_berry_production_actions() {
        let adapter = crate::upgrade::Adapter::YarnBerry;
        assert!(crate::upgrade::portal_adapter_enabled(adapter));
        assert_eq!(
            crate::upgrade::readiness()["yarnBerry"]["state"],
            "approval_available"
        );
        direct_linux_node_production_actions(adapter, "yarn-berry", "yarn.lock");
    }
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn berry_action_scope_local_no_probe() {
        use crate::{
            composer, nuget, project, repository,
            scan::{self, Lookup, Metadata, ScanLookups},
            upgrade::Adapter,
        };
        use std::{fs, path::Path};
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/runtime-node-2026-12-24/yarn-berry");
        let manifest = fs::read(fixture.join("before-manifest.json")).unwrap();
        let lock = fs::read_to_string(fixture.join("before-yarn.lock")).unwrap();
        assert!(lock.contains("version: 10"));
        for qualified in [true, false] {
            let t = tempfile::tempdir().unwrap();
            let repo = t.path().join("repo");
            fs::create_dir(&repo).unwrap();
            fs::write(repo.join("package.json"), &manifest).unwrap();
            fs::write(
                repo.join("yarn.lock"),
                if qualified {
                    lock.clone()
                } else {
                    lock.replace("version: 10", "version: 8")
                },
            )
            .unwrap();
            for args in [
                &["init", "-b", "main"][..],
                &["config", "user.name", "Fixture"],
                &["config", "user.email", "fixture@example.invalid"],
                &["add", "package.json", "yarn.lock"],
                &["commit", "-m", "synthetic Berry structural fixture"],
            ] {
                repository::git(&repo, args).unwrap();
            }
            let store = Store::new(&t.path().join("state")).unwrap();
            let names = vec!["is-number".into(), "escape-string-regexp".into()];
            let input:project::Input=serde_json::from_value(json!({"id":"synthetic","name":"Synthetic","repo":repo,"defaultBranch":"main","branches":["main"],"publicNpm":false,"allowedScopes":[],"publicYarnPackages":names})).unwrap();
            let (binding, _) =
                project::save(&store, input, false, "REGISTER PROJECT synthetic").unwrap();
            let fetch = |name: &str| match name {
                "is-number" => Ok(Metadata {
                    versions: vec!["6.0.0".into(), "7.0.0".into()],
                    latest: Some("7.0.0".into()),
                    source: Some("synthetic public fixture".into()),
                }),
                "escape-string-regexp" => Ok(Metadata {
                    versions: vec!["4.0.0".into()],
                    latest: Some("4.0.0".into()),
                    source: Some("synthetic public fixture".into()),
                }),
                _ => panic!("unexpected fixture name"),
            };
            let mut report = scan::scan_with_lookups(
                &repo,
                "main",
                false,
                ScanLookups {
                    root: Lookup::None,
                    composer: composer::Lookup::None,
                    nested: Lookup::None,
                    yarn: Lookup::Public {
                        allowed_scopes: &names,
                        fetch: &fetch,
                    },
                    bun: Lookup::None,
                    nuget: nuget::Lookup::None,
                },
            )
            .unwrap();
            report.project = Some(binding);
            let (scan_id, _) = approval::store_report(&store, report.clone()).unwrap();
            let request = json!({"action":"upgrade_draft","project_id":"synthetic","branch":"main","scan_id":scan_id,"adapter":Adapter::YarnBerry,"selections":[{"id":"dependencies:is-number","target":"7.0.0"}]});
            let view =
                crate::upgrade::portal_flow::report_scope(&store, &scan_id, &report, true).unwrap();
            assert_eq!(view["adapter"], "yarnBerry");
            assert_eq!(view["eligible"], qualified);
            assert_eq!(
                perform(&store, serde_json::from_value(request).unwrap()).is_ok(),
                qualified
            );
            assert!(
                repository::git(&repo, &["status", "--porcelain"])
                    .unwrap()
                    .is_empty()
            );
        }
        println!("BERRY_ACTION_LOCAL_SCOPE_NO_PROBE_OK");
    }
    #[cfg(target_os = "linux")]
    fn direct_linux_node_production_actions(
        adapter: crate::upgrade::Adapter,
        fixture: &str,
        lock_name: &str,
    ) {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        use crate::{project, repository, upgrade::Adapter};
        use std::{fs, path::Path};
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/runtime-node-2026-12-24")
            .join(fixture);
        let manifest = fs::read(fixtures.join("before-manifest.json")).unwrap();
        let lock = fs::read(fixtures.join(format!("before-{lock_name}"))).unwrap();
        fs::write(repo.join("package.json"), &manifest).unwrap();
        fs::write(repo.join(lock_name), &lock).unwrap();
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.name", "Synthetic"],
            &["config", "user.email", "fixture@example.invalid"],
            &["add", "package.json", lock_name],
            &["commit", "-m", "approved exact public fixture"],
        ] {
            repository::git(&repo, args).unwrap();
        }
        let store = Store::new(&tmp.path().join("state")).unwrap();
        let profile: project::Input = serde_json::from_value(json!({"id":"synthetic","name":"Synthetic","repo":repo,"defaultBranch":"main","branches":["main"],"publicNpm":adapter==Adapter::PnpmV9,"allowedScopes":if adapter==Adapter::PnpmV9{vec!["is-number","escape-string-regexp"]}else{vec![]},"publicYarnPackages":if matches!(adapter,Adapter::YarnClassic|Adapter::YarnBerry){vec!["is-number","escape-string-regexp"]}else{vec![]},"publicBunPackages":if adapter==Adapter::BunText{vec!["is-number","escape-string-regexp"]}else{vec![]}})).unwrap();
        project::save(&store, profile, false, "REGISTER PROJECT synthetic").unwrap();
        let (scan_id, report) = project::scan_project(&store, "synthetic", Some("main")).unwrap();
        assert!(
            crate::upgrade::portal_flow::report_scope(&store, &scan_id, &report.report, true)
                .unwrap()["eligible"]
                == true
        );
        let call = |request: Value| perform(&store, serde_json::from_value(request).unwrap());
        let draft = json!({"action":"upgrade_draft","project_id":"synthetic","branch":"main","scan_id":scan_id,"adapter":adapter,"selections":[{"id":"dependencies:is-number","target":"7.0.0"}]});
        let intent = call(draft.clone()).unwrap();
        assert!(call(draft).is_err());
        let id = intent["intentId"].as_str().unwrap();
        let runtime = call(json!({"action":"upgrade_runtime_preview","project_id":"synthetic","branch":"main","intent_id":id})).unwrap();
        let fingerprint = runtime["fingerprint"].as_str().unwrap();
        let prepare = json!({"action":"upgrade_prepare","project_id":"synthetic","branch":"main","intent_id":id,"confirmation":format!("PREPARE UPGRADES {}",&id[..12]),"runtime_fingerprint":fingerprint,"runtime_confirmation":format!("TRUST RUNTIME {}",&fingerprint[..12]),"trusted_checks_confirmation":format!("RUN TRUSTED CHECKS {}",&id[..12])});
        let view = call(prepare.clone()).unwrap();
        assert_eq!(view["status"], "validated");
        assert!(call(prepare).is_err());
        let cid = view["candidateId"].as_str().unwrap();
        let validation = view["validationId"].as_str().unwrap();
        let approved=call(json!({"action":"upgrade_candidate_approve","project_id":"synthetic","branch":"main","candidate_id":cid,"confirmation":format!("APPROVE CANDIDATE {}",&validation[..12])})).unwrap();
        let receipt = approved["receiptId"].as_str().unwrap();
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), manifest);
        assert_eq!(fs::read(repo.join(lock_name)).unwrap(), lock);
        let apply = json!({"action":"upgrade_apply","project_id":"synthetic","branch":"main","candidate_id":cid,"receipt_id":receipt,"confirmation":format!("APPLY CANDIDATE {}",&receipt[..12])});
        assert_eq!(call(apply.clone()).unwrap()["status"], "applied_local");
        assert!(call(apply).is_err());
        assert_eq!(
            crate::upgrade_pnpm::strict_json(&fs::read(repo.join("package.json")).unwrap())
                .unwrap(),
            crate::upgrade_pnpm::strict_json(
                &fs::read(fixtures.join("after-manifest.json")).unwrap()
            )
            .unwrap()
        );
        assert_eq!(
            fs::read(repo.join(lock_name)).unwrap(),
            fs::read(fixtures.join(format!("after-{lock_name}"))).unwrap()
        );
        assert_eq!(call(json!({"action":"upgrade_operation_status","project_id":"synthetic","branch":"main"})).unwrap()["status"],"terminal");
        println!(
            "DIRECT_LINUX_{}_PRODUCTION_ACTIONS_OK",
            match adapter {
                Adapter::PnpmV9 => "PNPM",
                Adapter::YarnClassic => "YARN_CLASSIC",
                Adapter::YarnBerry => "YARN_BERRY",
                Adapter::BunText => "BUN",
                _ => unreachable!(),
            }
        );
    }
    #[test]
    fn alternate_portal_contract_platform_scoped() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(&d.path().join("state")).unwrap();
        let readiness = perform(&store, Action::UpgradeReadiness).unwrap();
        assert_eq!(readiness["npm"]["state"], "approval_available");
        for name in ["pnpm", "yarn", "yarnBerry", "bun"] {
            assert_eq!(
                readiness[name]["state"] == "approval_available",
                cfg!(all(target_os = "linux", target_arch = "x86_64"))
            );
        }
        for name in ["composer", "nuget"] {
            assert_ne!(readiness[name]["state"], "approval_available");
        }
        for adapter in [
            crate::upgrade::Adapter::PnpmV9,
            crate::upgrade::Adapter::YarnClassic,
            crate::upgrade::Adapter::YarnBerry,
            crate::upgrade::Adapter::BunText,
            crate::upgrade::Adapter::ComposerRoot,
        ] {
            let e = perform(
                &store,
                Action::UpgradeDraft {
                    project_id: "fixture".into(),
                    branch: "main".into(),
                    scan_id: "missing".into(),
                    adapter,
                    selections: vec![],
                },
            )
            .unwrap_err();
            if cfg!(all(target_os = "linux", target_arch = "x86_64"))
                && matches!(
                    adapter,
                    crate::upgrade::Adapter::PnpmV9
                        | crate::upgrade::Adapter::YarnClassic
                        | crate::upgrade::Adapter::YarnBerry
                        | crate::upgrade::Adapter::BunText
                )
            {
                assert!(!e.to_string().contains("until runtime qualification passes"));
            } else {
                assert!(e.to_string().contains("until runtime qualification passes"));
            }
        }
        assert!(
            perform(
                &store,
                Action::UpgradeReopen {
                    project_id: "fixture".into(),
                    branch: "main".into(),
                    candidate_id: "missing".into()
                }
            )
            .is_err()
        );
        assert!(
            perform(
                &store,
                Action::UpgradeRecover {
                    project_id: "fixture".into(),
                    branch: "main".into(),
                    receipt_id: "missing".into(),
                    confirmation: "RECOVER CANDIDATE missing".into()
                }
            )
            .is_err()
        );
        assert!(
            store
                .artifact_ids(state::UPGRADE_INTENTS)
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn alternate_actions_reject_unsigned_inputs_and_unknown_fields() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let id = "a".repeat(64);
        let actions = [
            json!({"action":"upgrade_operation_status","project_id":"fixture","branch":"main"}),
            json!({"action":"upgrade_operation_retire","project_id":"fixture","branch":"main","operation_id":id,"confirmation":"cancel"}),
            json!({"action":"upgrade_prepare","project_id":"fixture","branch":"main","intent_id":id,"confirmation":"cancel","runtime_fingerprint":id,"runtime_confirmation":"cancel","trusted_checks_confirmation":null}),
            json!({"action":"upgrade_intent_status","project_id":"fixture","branch":"main","intent_id":id}),
            json!({"action":"upgrade_candidate_approve","project_id":"fixture","branch":"main","candidate_id":id,"confirmation":"cancel"}),
            json!({"action":"upgrade_apply","project_id":"fixture","branch":"main","candidate_id":id,"receipt_id":id,"confirmation":"cancel"}),
            json!({"action":"upgrade_candidate_status","project_id":"fixture","branch":"main","candidate_id":id}),
            json!({"action":"upgrade_recover","project_id":"fixture","branch":"main","receipt_id":id,"confirmation":"cancel"}),
        ];
        for raw in actions {
            let mut extra = raw.clone();
            extra["skip_gate"] = json!(true);
            assert!(serde_json::from_value::<Action>(extra).is_err());
            assert!(perform(&store, serde_json::from_value::<Action>(raw).unwrap()).is_err());
        }
        for kind in [
            state::UPGRADE_INTENTS,
            state::UPGRADE_PREPARE_RECEIPTS,
            state::UPGRADE_RECEIPTS,
            state::UPGRADE_PREPARED,
        ] {
            assert!(store.artifact_ids(kind).unwrap().is_empty());
        }
    }
    #[test]
    fn mixed_draft_portal_rejects_unsigned_or_foreign_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(&tmp.path().join("state")).unwrap();
        let id = "a".repeat(64);
        let actions = [
            json!({"action":"mixed_npm_rows","project_id":"missing","branch":"main","scan_id":id}),
            json!({"action":"mixed_npm_review","project_id":"missing","branch":"main","scan_id":id,"selections":[]}),
            json!({"action":"mixed_npm_preview","project_id":"missing","branch":"main","intent_id":id,"confirmation":"DRAFT MIXED aaaaaaaaaaaa"}),
            json!({"action":"mixed_npm_export","project_id":"missing","branch":"main","draft_id":id,"confirmation":"EXPORT MIXED DRAFT aaaaaaaaaaaa"}),
        ];
        for raw in actions {
            let mut extra = raw.clone();
            extra["apply"] = json!(true);
            assert!(serde_json::from_value::<Action>(extra).is_err());
            assert!(perform(&store, serde_json::from_value::<Action>(raw).unwrap()).is_err());
        }
        assert!(
            store
                .artifact_ids(state::MIXED_NPM_INTENTS)
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .artifact_ids(state::MIXED_NPM_DRAFTS)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn chat_link_never_contains_the_browser_bearer() {
        let portal = ChatPortal {
            origin: "http://127.0.0.1:43123".into(),
            token: "fixture-secret".into(),
        };
        let (public, private) = portal.urls(Some("draft-id"), None).unwrap();
        assert_eq!(public, "http://127.0.0.1:43123/?draft=draft-id");
        assert!(!public.contains("fixture-secret"));
        assert_eq!(private, format!("{public}#fixture-secret"));
    }
    #[test]
    fn loopback_auth_requires_host_exact_origin_and_bearer() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(&tmp.path().join("state")).unwrap();
        let p = Portal {
            store,
            token: "fixture-token".into(),
            origin: "http://127.0.0.1:43123".into(),
            host: "127.0.0.1:43123".into(),
            assets: tmp.path().into(),
        };
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            header::HeaderValue::from_static("127.0.0.1:43123"),
        );
        assert!(allowed_request(&p, &h, false));
        assert!(!allowed_request(&p, &h, true));
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer fixture-token"),
        );
        assert!(!allowed_request(&p, &h, true));
        h.insert(
            header::ORIGIN,
            header::HeaderValue::from_static("http://127.0.0.1:43123"),
        );
        assert!(allowed_request(&p, &h, true));
        h.insert(
            header::ORIGIN,
            header::HeaderValue::from_static("http://other.example"),
        );
        assert!(!allowed_request(&p, &h, true));
        assert!(!allowed_request(&p, &h, false));
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
async fn exercise_cargo_fixture_http(mode:crate::cargo_report::native_fixture::portal_fixture::Mode,interrupt: bool) {
    use crate::{cargo_report::native_fixture::portal_fixture as cargo, repository};
    let root = cargo::fixture(mode).unwrap();
    let t = tempfile::tempdir_in(root).unwrap();
    let repo = t.path().join("repo");
    let state = t.path().join("state");
    let assets = t.path().join("assets");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir(&assets).unwrap();
    fs::write(assets.join("index.html"), b"synthetic").unwrap();
    let b = cargo::source_bytes(mode).unwrap();
    let a = cargo::captured_after();
    let paths = [repo.join("Cargo.toml"), repo.join("Cargo.lock")];
    let source = repo.join("src/lib.rs");
    let other = repo.join("unrelated.txt");
    for i in 0..2 {
        fs::write(&paths[i], &b[i]).unwrap();
    }
    fs::write(&source, &b[2]).unwrap();
    fs::write(&other, b"preserved synthetic bytes").unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Fixture"],
        &["config", "user.email", "fixture@example.invalid"],
        &["config", "core.autocrlf", "false"],
        &[
            "add",
            "Cargo.toml",
            "Cargo.lock",
            "src/lib.rs",
            "unrelated.txt",
        ],
        &["commit", "-m", "synthetic Cargo HTTP fixture"],
    ] {
        repository::git(&repo, args).unwrap();
    }
    let store = Store::new(&state).unwrap();
    let profile:project::Input=serde_json::from_value(json!({"id":mode.project(),"name":"Synthetic Cargo","repo":repo,"defaultBranch":"main","branches":["main"],"publicNpm":false,"allowedScopes":[]})).unwrap();
    project::save(&store, profile, false, &format!("REGISTER PROJECT {}",mode.project())).unwrap();
    let (listener, p) = bind_portal(store, &assets).await.unwrap();
    let host = p.host.clone();
    let origin = p.origin.clone();
    let bearer = p.token.clone();
    let server = tokio::spawn(async move { axum::serve(listener, router(p)).await.unwrap() });
    let paths1 = paths.clone();
    let b1 = b.clone();
    let a1 = a.clone();
    let source1 = source.clone();
    let other1 = other.clone();
    let receipt=tokio::task::spawn_blocking(move||{
        let agent=ureq::Agent::config_builder().proxy(None).http_status_as_error(false).timeout_global(Some(std::time::Duration::from_secs(if mode==cargo::Mode::Direct{600}else{180}))).build().new_agent();
        let call_as=|action:&str,request:Value,auth:bool,branch:&str|{
            let body=json!({"action":action,"project_id":mode.project(),"branch":branch,"request":request});
            let mut req=agent.post(format!("{origin}/api/action")).header("host",&host).header("origin",&origin).header("content-type","application/json");
            if auth{req=req.header("authorization",format!("Bearer {bearer}"));}
            let mut res=req.send(serde_json::to_vec(&body).unwrap()).unwrap();let status=res.status().as_u16();let val:Value=serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap_or(Value::Null);
            (status,val["data"].clone())
        };
        let call=|request:Value,auth:bool,branch:&str|call_as(mode.action(),request,auth,branch);
        let other_action=if mode==cargo::Mode::Direct{"cargo_fixture"}else{"cargo_direct_fixture"};
        let review=json!({"step":"review","selected":"base64","from":"0.22.1","target":"0.23.1","confirmation":mode.review()});
        assert_eq!(call_as(other_action,review.clone(),true,"main").0,400);
        assert_eq!(call(review.clone(),false,"main").0,403);assert_eq!(call(review.clone(),true,"elsewhere").0,400);
        let mut bad=review.clone();bad["target"]=json!("0.23.2");assert_eq!(call(bad,true,"main").0,400);
        let (status,i)=call(review,true,"main");assert_eq!(status,200);assert_eq!(i["fixtureProofOnly"],true);assert_eq!(i["approvedArchives"].as_array().unwrap().len(),3);assert_eq!(i["sourceMode"],mode.label());
        assert_eq!(i["coreInventory"].is_string(),mode==cargo::Mode::Direct);
        let prepare=json!({"step":"prepare","intent_id":i["intentId"],"confirmation":i["confirmation"],"runtime_confirmation":i["runtimeConfirmation"],"trusted_checks_confirmation":i["trustedChecksConfirmation"]});
        assert_eq!(call_as(other_action,prepare.clone(),true,"main").0,400);
        let mut bad=prepare.clone();bad["runtime_path"]=json!("/unreviewed/runtime");assert_ne!(call(bad,true,"main").0,200);
        let mut bad=prepare.clone();bad["runtime_confirmation"]=json!("YES");assert_eq!(call(bad,true,"main").0,400);
        let mut bad=prepare.clone();bad["trusted_checks_confirmation"]=json!("YES");assert_eq!(call(bad,true,"main").0,400);
        fs::write(&other1,b"unreviewed dirty source").unwrap();assert_eq!(call(prepare.clone(),true,"main").0,400);fs::write(&other1,b"preserved synthetic bytes").unwrap();
        let (status,c)=call(prepare.clone(),true,"main");assert_eq!(status,200);assert_eq!(c["status"],"fixture_validated");assert_eq!(c["nativeReport"],2);assert_eq!(c["sourceMode"],mode.label());
        assert_eq!(c["directProof"].as_str().is_some_and(|p|p.len()==64),mode==cargo::Mode::Direct);
        assert_eq!(call(prepare,true,"main").0,400);
        for i in 0..2{assert_eq!(fs::read(&paths1[i]).unwrap(),b1[i]);}
        let cid=c["candidateId"].as_str().unwrap();let approve=json!({"step":"approve","candidate_id":cid,"confirmation":format!("{} {}",mode.approve(),&cid[..12])});
        let (status,r)=call(approve.clone(),true,"main");assert_eq!(status,200);assert_eq!(call(approve,true,"main").0,400);
        let rid=r["receiptId"].as_str().unwrap();assert_eq!(call(json!({"step":"status","receipt_id":rid}),true,"main").1["status"],"approved");
        let apply=json!({"step":"apply","receipt_id":rid,"confirmation":format!("{} {}",mode.apply(),&rid[..12]),"interrupt":interrupt});
        let mut bad=apply.clone();bad["confirmation"]=json!("YES");assert_eq!(call(bad,true,"main").0,400);
        assert_eq!(call_as(other_action,apply.clone(),true,"main").0,400);
        let (status,result)=call(apply.clone(),true,"main");assert_eq!(status,200);assert_eq!(result["status"],if interrupt{"recovery_required"}else{"applied"});
        assert_eq!(call(apply,true,"main").0,400);
        assert_eq!(fs::read(&paths1[0]).unwrap(),a1[0]);assert_eq!(fs::read(&paths1[1]).unwrap(),if interrupt{&b1[1]}else{&a1[1]}.clone());
        assert_eq!(fs::read(&source1).unwrap(),b1[2]);assert_eq!(fs::read(&other1).unwrap(),b"preserved synthetic bytes");
        rid.to_owned()
    }).await.unwrap();
    server.abort();
    let _ = server.await;
    let (listener, p) = bind_portal(Store::new(&state).unwrap(), &assets)
        .await
        .unwrap();
    let host = p.host.clone();
    let origin = p.origin.clone();
    let bearer = p.token.clone();
    let server = tokio::spawn(async move { axum::serve(listener, router(p)).await.unwrap() });
    tokio::task::spawn_blocking(move||{
        let agent=ureq::Agent::config_builder().proxy(None).http_status_as_error(false).timeout_global(Some(std::time::Duration::from_secs(60))).build().new_agent();
        let call=|request:Value|{
            let body=json!({"action":mode.action(),"project_id":mode.project(),"branch":"main","request":request});
            let mut res=agent.post(format!("{origin}/api/action")).header("host",&host).header("origin",&origin).header("authorization",format!("Bearer {bearer}")).header("content-type","application/json").send(serde_json::to_vec(&body).unwrap()).unwrap();
            let status=res.status().as_u16();let val:Value=serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap();
            (status,val["data"].clone())
        };
        let status=json!({"step":"status","receipt_id":receipt});
        let reopened=call(status.clone()).1;
        assert_eq!(reopened["status"],if interrupt{"recovery_required"}else{"applied"});
        assert_eq!(reopened["sourceMode"],mode.label());
        assert_eq!(reopened["directProof"].as_str().is_some_and(|p|p.len()==64),mode==cargo::Mode::Direct);
        let recover=json!({"step":"recover","receipt_id":receipt,"confirmation":format!("{} {}",mode.recover(),&receipt[..12])});
        if interrupt{
            let mut bad=recover.clone();bad["confirmation"]=json!("YES");assert_eq!(call(bad).0,400);
            fs::write(&paths[0],b"unknown external bytes").unwrap();assert_eq!(call(recover.clone()).0,400);assert_eq!(fs::read(&paths[0]).unwrap(),b"unknown external bytes");
            fs::write(&paths[0],&a[0]).unwrap();
            assert_eq!(call(recover.clone()).1["status"],"rolled_back");assert_eq!(call(recover).0,400);assert_eq!(call(status).1["status"],"rolled_back");
            for i in 0..2{assert_eq!(fs::read(&paths[i]).unwrap(),b[i]);}
        }else{assert_eq!(call(recover).0,400);}
        assert_eq!(fs::read(&source).unwrap(),b[2]);assert_eq!(fs::read(&other).unwrap(),b"preserved synthetic bytes");
    }).await.unwrap();
    server.abort();
    println!(
        "CARGO_{}_NATIVE_HTTP_{}_OK",
        if mode==cargo::Mode::Direct{"DIRECT"}else{"CAPTURED"},
        if interrupt { "RECOVERY" } else { "APPLY" }
    );
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "approved exact offline Cargo fixture, actual loopback only"]
async fn cargo_captured_fixture_http_apply() {
    exercise_cargo_fixture_http(crate::cargo_report::native_fixture::portal_fixture::Mode::Captured,false).await;
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "approved exact offline Cargo fixture, actual loopback only"]
async fn cargo_captured_fixture_http_recovery() {
    exercise_cargo_fixture_http(crate::cargo_report::native_fixture::portal_fixture::Mode::Captured,true).await;
}

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[tokio::test(flavor="multi_thread")]
#[ignore="explicit approved fixed public Cargo direct source, actual native runtime and loopback only"]
async fn cargo_direct_fixture_http_apply(){
 exercise_cargo_fixture_http(crate::cargo_report::native_fixture::portal_fixture::Mode::Direct,false).await;
}
#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[tokio::test(flavor="multi_thread")]
#[ignore="explicit approved fixed public Cargo direct source, actual native runtime and loopback only"]
async fn cargo_direct_fixture_http_recovery(){
 exercise_cargo_fixture_http(crate::cargo_report::native_fixture::portal_fixture::Mode::Direct,true).await;
}
