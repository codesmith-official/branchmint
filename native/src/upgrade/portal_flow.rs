//! Local authenticated portal orchestration. Linux x64 qualified root pnpm v9, Yarn Classic, exact Yarn Berry and Bun selected updates.
//! No MCP/CLI routes call these functions. A consumed request is never retried.
use super::{Adapter, intent, runner, transaction};
use crate::{
    Result, project,
    state::{self, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
const INTENTS: &str = "upgrade-portal-intents";
const CANDIDATES: &str = "upgrade-portal-candidates";
mod branch_flow;
pub(crate) use branch_flow::{BranchLease, operation_retire, operation_status};

// A publisher/runtime qualification is release-controlled, never a browser or
// environment flag. Empty until an independently reviewed host qualification
// records exact executable and manager-bundle identities including DLL trust.
struct QualifiedRuntime {
    adapter: Adapter,
    version: &'static str,
    executable_sha256: &'static str,
    entry_sha256: Option<&'static str>,
    bundle_sha256: Option<&'static str>,
    bundle_files: usize,
}
const QUALIFIED_WINDOWS_RUNTIMES: &[QualifiedRuntime] = &[];
// Lexical/metadata checks do not distinguish a fixed drive from a mapped network drive.
// Keep false until a trusted platform API verifies local fixed drives before IO.
const WINDOWS_FIXED_DRIVE_PROOF_AVAILABLE: bool = false;

#[derive(Clone, Copy)]
pub(super) enum Policy {
    Production,
    #[cfg(test)]
    Fixture,
    // Same Linux local-trust policy as production, without enabling any
    // production adapter. Only explicitly approved direct fixture tests use it.
    #[cfg(all(test, target_os = "linux"))]
    LinuxCandidate,
}
impl Policy {
    pub(super) fn allowed(self, adapter: Adapter) -> bool {
        let known = matches!(
            adapter,
            Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::YarnBerry | Adapter::BunText
        );
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        if matches!(self, Self::Fixture) && adapter == Adapter::ComposerRoot {
            return super::runner::composer_fixture::approved();
        }
        #[cfg(test)]
        if matches!(self, Self::Fixture)
            && adapter == Adapter::YarnBerry
            && cfg!(target_os = "linux")
            && std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() == Ok("1")
        {
            return true;
        }
        #[cfg(all(test, target_os = "linux"))]
        if matches!(self, Self::LinuxCandidate) && adapter == Adapter::YarnBerry {
            return std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref()
                == Ok("1");
        }
        known
            && match self {
                Self::Production => {
                    (cfg!(target_os = "linux") && super::adapter_enabled(adapter))
                        || (cfg!(target_os = "windows")
                            && WINDOWS_FIXED_DRIVE_PROOF_AVAILABLE
                            && super::adapter_enabled(adapter)
                            && QUALIFIED_WINDOWS_RUNTIMES
                                .iter()
                                .any(|q| q.adapter == adapter))
                }
                #[cfg(test)]
                Self::Fixture => adapter != Adapter::YarnBerry,
                #[cfg(all(test, target_os = "linux"))]
                Self::LinuxCandidate => matches!(
                    adapter,
                    Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::BunText
                ),
            }
    }
    fn runtime(self, identity: &runner::RuntimeIdentity) -> Result<()> {
        let linux_local = cfg!(target_os = "linux")
            && matches!(self, Self::Production)
            && self.allowed(identity.adapter);
        #[cfg(all(test, target_os = "linux"))]
        let linux_local = linux_local || matches!(self, Self::LinuxCandidate);
        if linux_local {
            return self.linux_runtime(identity);
        }
        let pin = match identity.adapter {
            Adapter::PnpmV9 => "9.15.9",
            Adapter::YarnClassic => "1.22.22",
            Adapter::BunText => "1.5.0",
            #[cfg(test)]
            Adapter::YarnBerry if matches!(self, Self::Fixture) => "4.19.0",
            #[cfg(test)]
            Adapter::ComposerRoot
                if matches!(self, Self::Fixture) && self.allowed(identity.adapter) =>
            {
                "2.11.4"
            }
            _ => return Err("Unqualified manager".into()),
        };
        if matches!(self, Self::Production)
            && !QUALIFIED_WINDOWS_RUNTIMES.iter().any(|q| {
                q.adapter == identity.adapter
                    && q.version == identity.expected_version
                    && q.executable_sha256 == identity.executable_sha256
                    && q.entry_sha256 == identity.entry_sha256.as_deref()
                    && q.bundle_sha256 == identity.bundle_sha256.as_deref()
                    && q.bundle_files == identity.bundle_files
            })
        {
            return Err("Exact publisher-qualified Windows runtime identity is absent".into());
        }
        if !self.allowed(identity.adapter) || identity.expected_version != pin {
            return Err("This platform/manager/runtime remains report-only until exact release qualification passes".into());
        }
        Ok(())
    }
    fn linux_runtime(self, identity: &runner::RuntimeIdentity) -> Result<()> {
        // Runtime::discover/identity already resolve the local regular paths,
        // reject nested/remote mounts and hash the exact imported bundle.
        // This is explicit user local trust, not publisher certification.
        let identity_complete = if identity.adapter == Adapter::BunText {
            identity.entry.is_none()
                && identity.entry_sha256.is_none()
                && identity.bundle_root.is_none()
                && identity.bundle_sha256.is_none()
                && identity.bundle_files == 0
        } else {
            identity.entry.is_some()
                && identity.entry_sha256.is_some()
                && identity.bundle_root.is_some()
                && identity.bundle_sha256.is_some()
                && identity.bundle_files > 0
        };
        let version_supported = match identity.adapter {
            Adapter::PnpmV9 => crate::npm::stable(&identity.expected_version)
                .is_some_and(|v| v.major == 9 && v.to_string() == identity.expected_version),
            Adapter::YarnClassic => identity.expected_version == "1.22.22",
            Adapter::BunText => identity.expected_version == "1.5.0",
            Adapter::YarnBerry => identity.expected_version == "4.19.0",
            _ => false,
        };
        if !self.allowed(identity.adapter) || !version_supported || !identity_complete {
            return Err("Unsupported exact local manager runtime; locally reviewed executable and applicable bundle required".into());
        }
        Ok(())
    }
}

/// Read-only report-specific scope eligibility. No installed runtime probing,
/// process-manager invocation, publisher lookup, or receipt creation.
/// Separate Composer scope; Node upgradeScope retains its existing meaning.
/// Platform-only rows may be unknown to the report but verified later natively.
pub(crate) fn composer_report_scope(
    store: &Store,
    scan_id: &str,
    report: &crate::scan::Report,
    source_current: bool,
) -> Option<Value> {
    if report.composer_reports.is_empty() {
        return None;
    }
    let mut value = json!({"eligible":false,"scopeValid":false,"adapter":"composerRoot","platform":std::env::consts::OS,"expectedVersion":"2.11.4","packageManager":null,"lockKind":null,"manifestPath":"composer.json","lockPath":"composer.lock","root":".","scanId":scan_id,"projectId":report.project.as_ref().map(|p|&p.id),"branch":report.scope.branch,"commit":report.scope.commit,"sourceDigests":null,"reason":"Fresh exact standalone clean committed Composer root report required"});
    let result = (|| -> Result<crate::scan::Digests> {
        let stored: crate::approval::StoredScan = store.get(state::SCANS, scan_id)?;
        let age = crate::approval::now_ms()?
            .checked_sub(stored.created_at_ms)
            .ok_or("Report timestamp invalid")?;
        if age > 30 * 60 * 1000 {
            return Err("Report too old for exact source review".into());
        }
        if stored.report != *report
            || stored.local_npm_preview_scan
            || !source_current
            || report.mode != "committed"
            || report.scope.dirty
            || report.scope.checked_out.as_deref() != Some(report.scope.branch.as_str())
            || report.ecosystem != "composer"
            || report.root_node
            || !report.coverage_warnings.is_empty()
            || !report.nested_npm_reports.is_empty()
            || !report.nuget_reports.is_empty()
        {
            return Err("Standalone fresh Composer scope required".into());
        }
        let [group] = report.composer_reports.as_slice() else {
            return Err("Exactly one root Composer group required".into());
        };
        if group.root != "." || group.ecosystem != "composer" {
            return Err("Only standalone Composer root group supported".into());
        }
        let binding = report
            .project
            .as_ref()
            .ok_or("Configured project required")?;
        let (current, p, branch) = project::select(store, &binding.id, Some(&report.scope.branch))?;
        if current != *binding || p.repo != report.scope.repo || branch != report.scope.branch {
            return Err("Project registration changed".into());
        }
        let target = super::Target::for_adapter(Adapter::ComposerRoot);
        let (scope, m, l) = super::snapshot(&report.scope.repo, &branch, &target)?;
        let source = super::pair(&m, &l);
        if scope != report.scope || group.source_digests.as_ref() != Some(&source) {
            return Err("Current committed Composer pair differs".into());
        }
        intent::validate_composer_report_rows(report, &p, &source)?;
        Ok(source)
    })();
    if let Ok(source) = result {
        value["scopeValid"] = json!(true);
        value["lockKind"] = json!("composer-lock");
        value["sourceDigests"] = json!(source);
        value["reason"] = json!(
            "Exact report scope reviewed; Composer production source/runtime/host qualification pending"
        );
    }
    // This dormant source stage never advertises production eligibility.
    Some(value)
}
pub(crate) fn report_scope(
    store: &Store,
    scan_id: &str,
    report: &crate::scan::Report,
    source_current: bool,
) -> Option<Value> {
    let (mut adapter, version, mut kind) = match report.ecosystem.as_str() {
        "pnpm" => (Adapter::PnpmV9, "9.15.9", "pnpm-v9"),
        "yarn" => (Adapter::YarnClassic, "1.22.22", "yarn-classic-v1"),
        "bun" => (Adapter::BunText, "1.5.0", "bun-text-v2"),
        _ => return None,
    };
    let linux_pnpm = cfg!(target_os = "linux") && adapter == Adapter::PnpmV9;
    let platform = std::env::consts::OS;
    let target = super::Target::for_adapter(adapter);
    let mut value = json!({"eligible":false,"adapter":adapter,"platform":platform,"expectedVersion":version,
        "packageManager":null,"lockKind":null,"manifestPath":target.manifest_path,"lockPath":target.lock_path,
        "root":".","scanId":scan_id,"projectId":report.project.as_ref().map(|p|&p.id),"branch":report.scope.branch,
        "commit":report.scope.commit,"reason":"Fresh clean complete committed root report required"});
    if !source_current
        || report.mode != "committed"
        || report.scope.dirty
        || !report.root_complete()
        || !report.coverage_warnings.is_empty()
    {
        return Some(value);
    }
    let Ok((scope, manifest, lock)) =
        super::snapshot(&report.scope.repo, &report.scope.branch, &target)
    else {
        return Some(value);
    };
    if scope != report.scope || super::pair(&manifest, &lock) != report.source_digests {
        return Some(value);
    }
    let Ok(m) = crate::upgrade_pnpm::strict_json(&manifest) else {
        return Some(value);
    };
    let pin = m
        .get("packageManager")
        .and_then(Value::as_str)
        .and_then(|pin| {
            let (manager, version) = pin.split_once('@')?;
            if !matches!(manager, "pnpm" | "yarn" | "bun")
                || !crate::npm::stable(version).is_some_and(|v| v.to_string() == version)
            {
                return None;
            }
            Some(pin)
        });
    value["packageManager"] = json!(pin);
    let actual_kind = match adapter {
        Adapter::PnpmV9 => crate::pnpm::Lock::parse(&lock).ok().map(|_| "pnpm-v9"),
        Adapter::YarnClassic => crate::alternative_node::Lock::yarn(&lock)
            .ok()
            .map(|l| l.kind),
        Adapter::BunText => crate::alternative_node::Lock::bun(&lock)
            .ok()
            .map(|l| l.kind),
        _ => None,
    };
    value["lockKind"] = json!(actual_kind);
    if actual_kind == Some("yarn-berry") {
        adapter = Adapter::YarnBerry;
        kind = "yarn-berry";
        value["adapter"] = json!(adapter);
        value["expectedVersion"] = json!("4.19.0");
        if !super::portal_adapter_enabled(adapter) {
            value["reason"] = json!(
                "Yarn Berry selected upgrades require the qualified Linux x64 platform and exact runtime/archive scope"
            );
            return Some(value);
        }
    }
    let expected = match adapter {
        Adapter::PnpmV9 => "pnpm@9.15.9",
        Adapter::YarnClassic => "yarn@1.22.22",
        Adapter::YarnBerry => "yarn@4.19.0",
        Adapter::BunText => "bun@1.5.0",
        _ => "",
    };
    let pin_valid = if linux_pnpm {
        let version = pin.and_then(|p| p.strip_prefix("pnpm@"));
        if let Some(v) = version
            .filter(|v| crate::npm::stable(v).is_some_and(|s| s.major == 9 && s.to_string() == *v))
        {
            value["expectedVersion"] = json!(v);
            true
        } else {
            false
        }
    } else {
        pin == Some(expected)
    };
    if !pin_valid || actual_kind != Some(kind) {
        value["reason"] =
            json!("Exact committed supported packageManager pin and lock kind required");
        return Some(value);
    }
    if !super::portal_adapter_enabled(adapter) {
        value["reason"] = json!("Local runtime and host approval qualification pending");
        return Some(value);
    }
    let selected = report
        .rows
        .iter()
        .find(|row| row.status == "update_available" && row.recommended.is_some());
    let Some(row) = selected else {
        value["reason"] = json!("No exact reviewed update available");
        return Some(value);
    };
    // Derive all direct-row proof scope using signed report; no network or
    // persistent intent here. Detailed package archive proof follows consent.
    let ok = crate::approval::now_ms()
        .and_then(|now| {
            intent::derive(
                store,
                scan_id,
                adapter,
                &[crate::approval::Selection {
                    id: row.id.clone(),
                    target: row.recommended.clone(),
                }],
                now,
            )
        })
        .is_ok();
    value["eligible"] = json!(ok);
    value["reason"] = json!(if ok {
        "Exact report scope eligible for explicit local review; resolution and validation remain separate"
    } else {
        "Fresh exact direct public root scope required"
    });
    Some(value)
}

fn try_operation_lease(store: &Store, kind: &str, id: &str) -> Result<Option<state::FileLease>> {
    match store.operation_lease(kind, id) {
        Ok(lease) => Ok(Some(lease)),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) =>
        {
            Ok(None)
        }
        Err(_) => Err(
            "Local operation status unavailable; state integrity or access must be reviewed".into(),
        ),
    }
}
/// A worker may update and release its marker between the optimistic status
/// read and lock acquisition. Read the authoritative marker WITH the lease held.
fn settled_marker<T: Serialize + serde::de::DeserializeOwned>(
    store: &Store,
    kind: &str,
    id: &str,
) -> Result<Option<(state::FileLease, T)>> {
    let Some(lease) = try_operation_lease(store, kind, id)? else {
        return Ok(None);
    };
    let (_, latest) = store
        .named_get::<T>(kind, id)?
        .ok_or("Signed operation marker disappeared")?;
    Ok(Some((lease, latest)))
}
#[cfg(test)]
fn operation_busy(store: &Store, kind: &str, id: &str) -> Result<bool> {
    Ok(try_operation_lease(store, kind, id)?.is_none())
}
fn prefix(id: &str) -> Result<&str> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid signed upgrade identifier".into());
    }
    Ok(&id[..12])
}
fn scope(
    project: &project::Binding,
    branch: &str,
    expected_project: &str,
    expected_branch: &str,
) -> Result<()> {
    if project.id != expected_project || branch != expected_branch {
        return Err("Upgrade does not belong to selected project and branch".into());
    }
    Ok(())
}
fn current_intent(
    store: &Store,
    id: &str,
    project_id: &str,
    branch: &str,
    policy: Policy,
) -> Result<intent::Intent> {
    let signed: intent::Intent = store.get(state::UPGRADE_INTENTS, id)?;
    scope(&signed.project, &signed.scope.branch, project_id, branch)?;
    if !policy.allowed(signed.target.adapter) {
        return Err(
            "This manager is report-only on this platform until runtime qualification passes"
                .into(),
        );
    }
    let p = intent::fresh(store, id, true)?;
    if p != signed {
        return Err("Signed intent scope changed".into());
    }
    Ok(p)
}
pub(crate) fn runtime_preview(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
) -> Result<runner::RuntimeIdentity> {
    let guard = BranchLease::acquire(store, project_id, branch)?;
    guard.require_intent(store, id)?;
    current_intent(store, id, project_id, branch, Policy::Production)?;
    let identity = intent::runtime_preview(store, project_id, id)?;
    Policy::Production.runtime(&identity)?;
    Ok(identity)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntentState {
    project: project::Binding,
    branch: String,
    status: String,
    candidate_id: Option<String>,
    note: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CandidateState {
    project: project::Binding,
    branch: String,
    review_id: String,
    validation_id: String,
    status: String,
    receipt_id: Option<String>,
}
pub(crate) struct PrepareRequest {
    pub project_id: String,
    pub branch: String,
    pub intent_id: String,
    pub confirmation: String,
    pub runtime_fingerprint: String,
    pub runtime_confirmation: String,
    pub trusted_checks_confirmation: Option<String>,
}
pub(crate) fn prepare(store: &Store, r: PrepareRequest) -> Result<Value> {
    let guard = BranchLease::acquire(store, &r.project_id, &r.branch)?;
    guard.require_intent(store, &r.intent_id)?;
    prepare_with(store, r, Policy::Production, runner::resolve_installed)
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn fixture_bound_prepare(
    store: &Store,
    r: PrepareRequest,
    preview: &str,
    source_phrase: &str,
) -> Result<Value> {
    runner::composer_runtime_linux::with_bound_runtime_fixture(|| {
        runner::composer_runtime_linux::ci_phase("authoritative_intent_source_preview_start");
        let guard = BranchLease::acquire(store, &r.project_id, &r.branch)?;
        guard.require_intent(store, &r.intent_id)?;
        crate::composer_update::local_source_provider::verify_bound_source_for_prepare(
            store,
            &r.intent_id,
            preview,
            &r.runtime_fingerprint,
            source_phrase,
        )?;
        runner::composer_runtime_linux::ci_phase("authoritative_intent_source_preview_ok_prepare_start");
        let result = prepare_with(store, r, Policy::Fixture, |s, receipt| {
            runner::composer_runtime_linux::resolve_bound_native_candidate(
                s,
                receipt,
                preview,
                source_phrase,
            )
        });
        if result.is_ok() {
            runner::composer_runtime_linux::ci_phase("signed_prepared_candidate_ok");
        } else {
            runner::composer_runtime_linux::ci_phase("signed_prepare_failed_consumed_or_rejected");
        }
        result
    })
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn fixture_bound_approve(
    store: &Store,
    project_id: &str,
    branch: &str,
    candidate: &str,
    confirmation: &str,
) -> Result<Value> {
    runner::composer_runtime_linux::with_bound_runtime_fixture(|| {
        let guard = BranchLease::acquire(store, project_id, branch)?;
        guard.require_candidate(store, candidate)?;
        if runner::prepared_scope(store, candidate)?.target.adapter != Adapter::ComposerRoot {
            return Err("Only exact bound Composer fixture".into());
        }
        approve_with(
            store,
            project_id,
            branch,
            candidate,
            confirmation,
            Policy::Fixture,
        )
    })
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn fixture_bound_apply(
    store: &Store,
    project_id: &str,
    branch: &str,
    candidate: &str,
    receipt: &str,
    confirmation: &str,
    interrupt: bool,
) -> Result<Value> {
    runner::composer_runtime_linux::with_bound_runtime_fixture(|| {
        let guard = BranchLease::acquire(store, project_id, branch)?;
        guard.require_candidate(store, candidate)?;
        if runner::prepared_scope(store, candidate)?.target.adapter != Adapter::ComposerRoot {
            return Err("Only exact bound Composer fixture".into());
        }
        if interrupt {
            interrupt_composer_portal_application_fixture(
                store,
                project_id,
                branch,
                candidate,
                receipt,
                confirmation,
            )?;
            return Err("Expected synthetic interruption".into());
        }
        apply_with(
            store,
            project_id,
            branch,
            candidate,
            receipt,
            confirmation,
            Policy::Fixture,
        )
    })
}
pub(super) fn prepare_with(
    store: &Store,
    r: PrepareRequest,
    policy: Policy,
    resolve: impl FnOnce(&Store, &str) -> Result<runner::ResolvedCandidate>,
) -> Result<Value> {
    let p = current_intent(store, &r.intent_id, &r.project_id, &r.branch, policy)?;
    let identity = intent::runtime_preview(store, &r.project_id, &r.intent_id)?;
    policy.runtime(&identity)?;
    let fingerprint = identity.fingerprint()?;
    let pre = prefix(&r.intent_id)?;
    if r.confirmation != format!("PREPARE UPGRADES {pre}")
        || r.runtime_fingerprint != fingerprint
        || r.runtime_confirmation != format!("TRUST RUNTIME {}", prefix(&fingerprint)?)
        || r.trusted_checks_confirmation
            .as_ref()
            .is_some_and(|c| c != &format!("RUN TRUSTED CHECKS {pre}"))
    {
        return Err(
            "Explicit current resolver, runtime and optional trusted check consent required".into(),
        );
    }
    // A named operation lease and compare-and-set make identical POSTs
    // single-use across concurrent local portal workers and restarts.
    let _lease = store.operation_lease(INTENTS, &r.intent_id)?;
    let mut job = IntentState {
        project: p.project,
        branch: r.branch.clone(),
        status: "preparing".into(),
        candidate_id: None,
        note: None,
    };
    let marker = store.named_save(INTENTS, &r.intent_id, &job, None)?;
    let result = (|| {
        // Core revalidates source/consent and acquires project lease before any network.
        let receipt = intent::approve_prepare_with_runtime(
            store,
            &r.project_id,
            &r.intent_id,
            &r.confirmation,
            r.trusted_checks_confirmation.as_deref(),
            &r.runtime_fingerprint,
            &r.runtime_confirmation,
        )?;
        let c = resolve(store, &receipt)?;
        let binding = c
            .review
            .intent
            .as_ref()
            .ok_or("Unbound prepared candidate")?;
        if binding.intent_id != r.intent_id
            || binding.receipt_id != receipt
            || binding.project != job.project
            || c.review.scope.branch != job.branch
        {
            return Err("Prepared candidate context changed".into());
        }
        job.candidate_id = Some(c.id.clone());
        Ok(c.id)
    })();
    match result {
        Ok(candidate_id) => {
            job.status = "prepared".into();
            store.named_save(INTENTS, &r.intent_id, &job, Some(&marker))?;
            super::prepared_view(store, &r.project_id, &r.branch, &candidate_id)
        }
        Err(e) => {
            job.status = "failed".into();
            job.note=Some("Preparation failed or context changed. Do not retry this intent; obtain a fresh report and review.".into());
            store.named_save(INTENTS, &r.intent_id, &job, Some(&marker))?;
            Err(e)
        }
    }
}

pub(crate) fn intent_status(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
) -> Result<Value> {
    let p: intent::Intent = store.get(state::UPGRADE_INTENTS, id)?;
    scope(&p.project, &p.scope.branch, project_id, branch)?;
    if project::get(store, project_id)?.0 != p.project {
        return Err("Project registration changed; fresh review required".into());
    }
    let view = |status: &str, candidate: Option<&str>, note: Option<&str>| {
        json!({"status":status,"candidateId":candidate,"note":note,
        "intentId":id,"scanId":p.scan_id,"projectId":p.project.id,"branch":p.scope.branch,"commit":p.scope.commit})
    };
    let Some((_, mut job)) = store.named_get::<IntentState>(INTENTS, id)? else {
        let status = if (p.created_at_ms..p.expires_at_ms).contains(&crate::approval::now_ms()?) {
            "not_started"
        } else {
            "expired"
        };
        return Ok(view(status, None, None));
    };
    if job.project != p.project || job.branch != branch {
        return Err("Invalid saved preparation status binding".into());
    }
    let _lease = if job.status == "preparing" {
        match settled_marker::<IntentState>(store, INTENTS, id)? {
            None => return Ok(view("preparing", None, None)),
            Some((lease, latest)) => {
                job = latest;
                Some(lease)
            }
        }
    } else {
        None
    };
    if job.project != p.project || job.branch != branch {
        return Err("Invalid saved preparation status binding".into());
    }
    if job.status == "preparing" {
        return Ok(view(
            "failed",
            None,
            Some(
                "Preparation was interrupted or response lost before a signed candidate was recorded. Obtain a fresh report; never retry this intent.",
            ),
        ));
    }
    Ok(view(
        &job.status,
        job.candidate_id.as_deref(),
        job.note.as_deref(),
    ))
}
fn current_candidate(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
    policy: Policy,
) -> Result<(runner::ResolvedCandidate, project::Binding)> {
    let signed = runner::prepared_scope(store, id)?;
    let b = signed.intent.as_ref().ok_or("Unbound prepared candidate")?;
    scope(&b.project, &signed.scope.branch, project_id, branch)?;
    let p = current_intent(store, &b.intent_id, project_id, branch, policy)?;
    let c = runner::open_prepared(store, id)?;
    if c.review != signed || p.project != b.project || p.target != c.review.target {
        return Err("Candidate context changed".into());
    }
    policy.runtime(&intent::runtime_preview(store, project_id, &b.intent_id)?)?;
    // Only a candidate resulting from this exact local portal operation may advance.
    let (_, job) = store
        .named_get::<IntentState>(INTENTS, &b.intent_id)?
        .ok_or("Candidate was not prepared by local portal")?;
    if job.status != "prepared"
        || job.project != p.project
        || job.branch != branch
        || job.candidate_id.as_deref() != Some(id)
    {
        return Err("Candidate is not the exact completed portal preparation".into());
    }
    Ok((c, p.project))
}
pub(crate) fn approve(
    store: &Store,
    project_id: &str,
    branch: &str,
    candidate_id: &str,
    confirmation: &str,
) -> Result<Value> {
    let guard = BranchLease::acquire(store, project_id, branch)?;
    guard.require_candidate(store, candidate_id)?;
    approve_with(
        store,
        project_id,
        branch,
        candidate_id,
        confirmation,
        Policy::Production,
    )
}
pub(super) fn approve_with(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
    confirmation: &str,
    policy: Policy,
) -> Result<Value> {
    let _lease = store.operation_lease(CANDIDATES, id)?;
    let _project = store.operation_lease("projects", project_id)?;
    let (c, project) = current_candidate(store, project_id, branch, id, policy)?;
    let validation = c
        .validation_id
        .as_ref()
        .ok_or("Actual trusted baseline and candidate validation required")?;
    if c.status != "validated"
        || confirmation != format!("APPROVE CANDIDATE {}", prefix(validation)?)
    {
        return Err("Exact validated candidate approval required".into());
    }
    let mut job = CandidateState {
        project,
        branch: branch.into(),
        review_id: c.review_id.clone(),
        validation_id: validation.clone(),
        status: "approving".into(),
        receipt_id: None,
    };
    let marker = store.named_save(CANDIDATES, id, &job, None)?;
    match c.approve_application(store, confirmation) {
        Ok(receipt) => {
            job.status = "approved".into();
            job.receipt_id = Some(receipt.clone());
            store.named_save(CANDIDATES, id, &job, Some(&marker))?;
            Ok(json!({"receiptId":receipt}))
        }
        Err(e) => {
            job.status = "approval_failed".into();
            store.named_save(CANDIDATES, id, &job, Some(&marker))?;
            Err(e)
        }
    }
}
pub(crate) fn apply(
    store: &Store,
    project_id: &str,
    branch: &str,
    candidate_id: &str,
    receipt_id: &str,
    confirmation: &str,
) -> Result<Value> {
    let guard = BranchLease::acquire(store, project_id, branch)?;
    guard.require_candidate(store, candidate_id)?;
    apply_with(
        store,
        project_id,
        branch,
        candidate_id,
        receipt_id,
        confirmation,
        Policy::Production,
    )
}
pub(super) fn apply_with(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
    receipt_id: &str,
    confirmation: &str,
    policy: Policy,
) -> Result<Value> {
    if confirmation != format!("APPLY CANDIDATE {}", prefix(receipt_id)?) {
        return Err("Exact separate local apply confirmation required".into());
    }
    let (c, project) = current_candidate(store, project_id, branch, id, policy)?;
    let _lease = store.operation_lease(CANDIDATES, id)?;
    let (marker, mut job) = store
        .named_get::<CandidateState>(CANDIDATES, id)?
        .ok_or("Missing local candidate approval")?;
    if job.project != project
        || job.branch != branch
        || job.status != "approved"
        || job.receipt_id.as_deref() != Some(receipt_id)
        || job.review_id != c.review_id
        || Some(&job.validation_id) != c.validation_id.as_ref()
    {
        return Err(
            "Candidate approval is absent, used, or belongs to another exact candidate".into(),
        );
    }
    if transaction::portal_receipt_status(
        store,
        project_id,
        branch,
        &job.review_id,
        &job.validation_id,
        receipt_id,
    )? != "approved"
    {
        return Err("Candidate receipt was consumed or expired".into());
    }
    job.status = "applying".into();
    let marker = store.named_save(CANDIDATES, id, &job, Some(&marker))?;
    // Core owns the canonical project/worktree lock, revalidation, consumed
    // receipt, backup journal, exact two-file replacements and readback.
    match c.apply_application(store, receipt_id, confirmation) {
        Ok(()) => {
            job.status = "applied_local".into();
            store.named_save(CANDIDATES, id, &job, Some(&marker))?;
            Ok(json!({"status":"applied_local","receiptId":receipt_id}))
        }
        Err(e) => {
            job.status = "apply_failed".into();
            store.named_save(CANDIDATES, id, &job, Some(&marker))?;
            Err(e)
        }
    }
}

/// Test-only injected process loss after the exact applying CAS. The real
/// recovery/status paths are unchanged and exercised after reopening state.
#[cfg(test)]
pub(super) fn interrupt_composer_portal_application_fixture(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
    receipt_id: &str,
    confirmation: &str,
) -> Result<()> {
    if confirmation != format!("APPLY CANDIDATE {}", prefix(receipt_id)?) {
        return Err("Exact apply confirmation required".into());
    }
    let (c, project) = current_candidate(store, project_id, branch, id, Policy::Fixture)?;
    if c.review.target.adapter != Adapter::ComposerRoot {
        return Err("Expected Composer fixture".into());
    }
    let _lease = store.operation_lease(CANDIDATES, id)?;
    let (marker, mut job) = store
        .named_get::<CandidateState>(CANDIDATES, id)?
        .ok_or("Missing local candidate")?;
    if job.project != project
        || job.branch != branch
        || job.status != "approved"
        || job.receipt_id.as_deref() != Some(receipt_id)
        || job.review_id != c.review_id
        || Some(&job.validation_id) != c.validation_id.as_ref()
    {
        return Err("Wrong exact local candidate receipt".into());
    }
    if transaction::portal_receipt_status(
        store,
        project_id,
        branch,
        &job.review_id,
        &job.validation_id,
        receipt_id,
    )? != "approved"
    {
        return Err("Candidate receipt consumed or expired".into());
    }
    job.status = "applying".into();
    store.named_save(CANDIDATES, id, &job, Some(&marker))?;
    runner::interrupt_composer_portal_application_fixture(store, id, receipt_id, confirmation)
}
pub(crate) fn candidate_status(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
) -> Result<Value> {
    let Some((_, mut job)) = store.named_get::<CandidateState>(CANDIDATES, id)? else {
        let signed = runner::prepared_scope(store, id)?;
        let b = signed.intent.as_ref().ok_or("Unbound prepared candidate")?;
        scope(&b.project, &signed.scope.branch, project_id, branch)?;
        if project::get(store, project_id)?.0 != b.project {
            return Err("Project registration changed; fresh review required".into());
        }
        return Ok(json!({"status":"not_started","receiptId":null,"recoveryAvailable":false}));
    };
    scope(&job.project, &job.branch, project_id, branch)?;
    let _lease = if matches!(job.status.as_str(), "applying" | "approving") {
        match settled_marker::<CandidateState>(store, CANDIDATES, id)? {
            None => {
                if !project::get(store, project_id).is_ok_and(|(p, _)| p == job.project) {
                    return Err(
                        "Project registration changed; inspect recovery after operation finishes"
                            .into(),
                    );
                }
                return Ok(
                    json!({"status":job.status,"receiptId":job.receipt_id,"recoveryAvailable":false}),
                );
            }
            Some((lease, latest)) => {
                job = latest;
                Some(lease)
            }
        }
    } else {
        None
    };
    scope(&job.project, &job.branch, project_id, branch)?;
    let current_binding = project::get(store, project_id).is_ok_and(|(p, _)| p == job.project);
    if job.status == "approving" {
        if !current_binding {
            return Err("Project registration changed; fresh review required".into());
        }
        return Ok(json!({"status":"approval_failed","receiptId":null,"recoveryAvailable":false}));
    }
    // Read durable signed transaction state even when source is dirty after apply
    // or runtime consent is revoked. A valid sealed interrupted journal remains recoverable.
    let phase = if let Some(receipt) = job.receipt_id.as_deref() {
        let actual = transaction::portal_receipt_status(
            store,
            project_id,
            branch,
            &job.review_id,
            &job.validation_id,
            receipt,
        )?;
        match actual {
            "applied_local" | "rolled_back" | "recovery_required" | "consumed_unsealed"
            | "expired" => actual,
            "approved" if matches!(job.status.as_str(), "applying" | "apply_failed") => {
                "interrupted_unconsumed"
            }
            "approved" => job.status.as_str(),
            _ => return Err("Unknown transaction status".into()),
        }
    } else {
        job.status.as_str()
    };
    if !current_binding && phase != "recovery_required" {
        return Err("Project registration changed; fresh review required".into());
    }
    Ok(
        json!({"status":phase,"receiptId":job.receipt_id,"recoveryAvailable":phase=="recovery_required"}),
    )
}
pub(super) fn capabilities(
    store: &Store,
    project_id: &str,
    branch: &str,
    candidate: &runner::ResolvedCandidate,
) -> (bool, bool) {
    if candidate.status != "validated"
        || candidate.validation_id.is_none()
        || !Policy::Production.allowed(candidate.review.target.adapter)
        || branch_flow::active_candidate(store, project_id, branch, &candidate.id).is_err()
        || current_candidate(store, project_id, branch, &candidate.id, Policy::Production).is_err()
    {
        return (false, false);
    }
    match candidate_status(store, project_id, branch, &candidate.id)
        .ok()
        .and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
    {
        Some("not_started") => (true, false),
        Some("approved") => (false, true),
        _ => (false, false),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gate_is_linux_x64_qualified_node_only_and_unknown_versions_never_qualified() {
        for adapter in [
            Adapter::PnpmV9,
            Adapter::YarnClassic,
            Adapter::BunText,
            Adapter::YarnBerry,
            Adapter::ComposerRoot,
        ] {
            assert_eq!(
                Policy::Production.allowed(adapter),
                cfg!(all(target_os = "linux", target_arch = "x86_64"))
                    && matches!(
                        adapter,
                        Adapter::PnpmV9
                            | Adapter::YarnClassic
                            | Adapter::YarnBerry
                            | Adapter::BunText
                    )
            );
        }
        assert!(Policy::Fixture.allowed(Adapter::PnpmV9));
        assert_eq!(
            Policy::Fixture.allowed(Adapter::YarnBerry),
            cfg!(target_os = "linux")
                && std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() == Ok("1")
        );
        assert!(prefix("invalid").is_err());
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn linux_candidate_requires_exact_v9_and_local_bundle_identity() {
        let mut identity = runner::RuntimeIdentity {
            adapter: Adapter::PnpmV9,
            expected_version: "9.15.9".into(),
            executable: "/fixture/node".into(),
            executable_sha256: "a".repeat(64),
            entry: Some("/fixture/pnpm/bin/pnpm.cjs".into()),
            entry_sha256: Some("b".repeat(64)),
            bundle_root: Some("/fixture/pnpm".into()),
            bundle_sha256: Some("c".repeat(64)),
            bundle_files: 1,
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            composer_runtime: None,
        };
        assert!(Policy::LinuxCandidate.runtime(&identity).is_ok());
        identity.expected_version = "9.16.0".into();
        assert!(Policy::LinuxCandidate.runtime(&identity).is_ok());
        for version in ["8.15.9", "10.0.0", "9", "9.0.0-beta.1", "09.1.0", "latest"] {
            identity.expected_version = version.into();
            assert!(Policy::LinuxCandidate.runtime(&identity).is_err());
        }
        identity.expected_version = "9.15.9".into();
        identity.bundle_sha256 = None;
        assert!(Policy::LinuxCandidate.runtime(&identity).is_err());
        assert_eq!(
            Policy::Production.allowed(Adapter::PnpmV9),
            cfg!(target_arch = "x86_64")
        );
        assert!(Policy::Production.runtime(&identity).is_err());
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn linux_candidate_yarn_bun_require_exact_pin_and_bundle_shape() {
        let mut id = runner::RuntimeIdentity {
            adapter: Adapter::YarnClassic,
            expected_version: "1.22.22".into(),
            executable: "/fixture/node".into(),
            executable_sha256: "a".repeat(64),
            entry: Some("/fixture/yarn/bin/yarn.js".into()),
            entry_sha256: Some("b".repeat(64)),
            bundle_root: Some("/fixture/yarn".into()),
            bundle_sha256: Some("c".repeat(64)),
            bundle_files: 1,
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            composer_runtime: None,
        };
        assert!(Policy::LinuxCandidate.runtime(&id).is_ok());
        id.expected_version = "1.22.21".into();
        assert!(Policy::LinuxCandidate.runtime(&id).is_err());
        id.expected_version = "1.22.22".into();
        id.bundle_sha256 = None;
        assert!(Policy::LinuxCandidate.runtime(&id).is_err());
        id.adapter = Adapter::BunText;
        id.expected_version = "1.5.0".into();
        assert!(Policy::LinuxCandidate.runtime(&id).is_err());
        id.executable = "/fixture/bun".into();
        id.entry = None;
        id.entry_sha256 = None;
        id.bundle_root = None;
        id.bundle_files = 0;
        assert!(Policy::LinuxCandidate.runtime(&id).is_ok());
        id.expected_version = "1.5.1".into();
        assert!(Policy::LinuxCandidate.runtime(&id).is_err());
        assert_eq!(
            Policy::Production.allowed(Adapter::YarnClassic),
            cfg!(target_arch = "x86_64")
        );
        assert_eq!(
            Policy::Production.allowed(Adapter::BunText),
            cfg!(target_arch = "x86_64")
        );
    }
    #[test]
    fn named_intent_index_is_single_use_and_durable() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(&t.path().join("state")).unwrap();
        let key = "a".repeat(64);
        let marker = json!({"status":"preparing"});
        let lease = s.operation_lease(INTENTS, &key).unwrap();
        assert!(s.operation_lease(INTENTS, &key).is_err());
        let id = s.named_save(INTENTS, &key, &marker, None).unwrap();
        assert!(s.named_save(INTENTS, &key, &marker, None).is_err());
        s.named_save(INTENTS, &key, &json!({"status":"failed"}), Some(&id))
            .unwrap();
        drop(lease);
        let reopened = Store::new(&t.path().join("state")).unwrap();
        assert_eq!(
            reopened
                .named_get::<Value>(INTENTS, &key)
                .unwrap()
                .unwrap()
                .1["status"],
            "failed"
        );
        assert!(reopened.named_save(INTENTS, &key, &marker, None).is_err());
    }

    #[test]
    fn status_rereads_completed_marker_with_lease_after_optimistic_pending_read() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        for (kind, pending, done, key) in [
            (INTENTS, "preparing", "prepared", "e".repeat(64)),
            (CANDIDATES, "approving", "approved", "f".repeat(64)),
            (CANDIDATES, "applying", "applied_local", "1".repeat(64)),
        ] {
            let worker = store.operation_lease(kind, &key).unwrap();
            let id = store
                .named_save(kind, &key, &json!({"status":pending}), None)
                .unwrap();
            let old = store.named_get::<Value>(kind, &key).unwrap().unwrap().1;
            assert_eq!(old["status"], pending);
            assert!(
                settled_marker::<Value>(&store, kind, &key)
                    .unwrap()
                    .is_none()
            );
            store
                .named_save(kind, &key, &json!({"status":done}), Some(&id))
                .unwrap();
            drop(worker);
            let (reader, latest) = settled_marker::<Value>(&store, kind, &key)
                .unwrap()
                .unwrap();
            assert_eq!(latest["status"], done);
            assert!(operation_busy(&store, kind, &key).unwrap());
            drop(reader);
        }
    }
    #[test]
    fn concurrent_named_state_cas_has_at_most_one_winner() {
        use std::sync::{Arc, Barrier};
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(&t.path().join("state")).unwrap();
        for kind in [INTENTS, CANDIDATES] {
            let key = if kind == INTENTS {
                "b".repeat(64)
            } else {
                "c".repeat(64)
            };
            let barrier = Arc::new(Barrier::new(3));
            let handles = (0..2)
                .map(|i| {
                    let s = s.clone();
                    let b = barrier.clone();
                    let k = key.clone();
                    std::thread::spawn(move || {
                        b.wait();
                        s.named_save(kind, &k, &json!({"request":i}), None).is_ok()
                    })
                })
                .collect::<Vec<_>>();
            barrier.wait();
            assert_eq!(
                handles
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .filter(|ok| *ok)
                    .count(),
                1
            );
            assert!(s.named_get::<Value>(kind, &key).unwrap().is_some());
            assert!(
                s.named_save(kind, &key, &json!({"replayed":true}), None)
                    .is_err()
            );
        }
    }
    #[test]
    fn inaccessible_operation_is_not_busy_and_corrupt_journal_is_not_missing() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path().join("state");
        let store = Store::new(&state).unwrap();
        let id = "d".repeat(64);
        let lease = store.operation_lease(INTENTS, &id).unwrap();
        assert!(operation_busy(&store, INTENTS, &id).unwrap());
        drop(lease);
        assert!(!operation_busy(&store, INTENTS, &id).unwrap());
        let op = state.join(INTENTS).join(format!("{id}.operation"));
        std::fs::remove_file(&op).unwrap();
        std::fs::create_dir(&op).unwrap();
        assert!(operation_busy(&store, INTENTS, &id).is_err());
        let (token, run) = store.create_run_directory().unwrap();
        assert!(!store.journal_exists(&token).unwrap());
        std::fs::write(run.join("apply-journal"), b"invalid file not directory").unwrap();
        assert!(store.journal_exists(&token).is_err());
    }
    #[test]
    #[ignore = "explicit owner-approved Windows direct public synthetic portal qualification only"]
    #[cfg(windows)]
    fn actual_windows_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_WINDOWS_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[
                (Adapter::PnpmV9, "pnpm9", "pnpm-lock.yaml"),
                (Adapter::YarnClassic, "yarn-classic", "yarn.lock"),
                (Adapter::BunText, "bun", "bun.lock"),
            ],
            runner::resolve_installed,
            false,
            Policy::Fixture,
        );
    }

    #[test]
    #[ignore = "explicit owner-approved Linux public pnpm synthetic portal qualification only"]
    #[cfg(target_os = "linux")]
    fn actual_linux_pnpm_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::PnpmV9, "pnpm9", "pnpm-lock.yaml")],
            runner::resolve_cloud_node_portal_fixture,
            false,
            Policy::LinuxCandidate,
        );
    }

    #[test]
    #[ignore = "explicit owner-approved Linux public Yarn Classic synthetic portal qualification only"]
    #[cfg(target_os = "linux")]
    fn actual_linux_yarn_classic_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::YarnClassic, "yarn-classic", "yarn.lock")],
            runner::resolve_cloud_node_portal_fixture,
            false,
            Policy::Fixture,
        );
    }
    #[test]
    #[ignore = "explicit owner-approved Linux public Bun synthetic portal qualification only"]
    #[cfg(target_os = "linux")]
    fn actual_linux_bun_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::BunText, "bun", "bun.lock")],
            runner::resolve_cloud_node_portal_fixture,
            false,
            Policy::Fixture,
        );
    }

    #[test]
    #[ignore = "explicit owner-approved Linux public Berry archive-bound synthetic portal qualification only"]
    #[cfg(target_os = "linux")]
    fn actual_linux_yarn_berry_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::YarnBerry, "yarn-berry", "yarn.lock")],
            runner::resolve_cloud_berry_portal_fixture,
            false,
            Policy::Fixture,
        );
    }

    #[test]
    #[ignore = "explicit owner-approved Linux public pnpm synthetic portal indexed recovery only"]
    #[cfg(target_os = "linux")]
    fn actual_linux_pnpm_indexed_portal_recovery() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::PnpmV9, "pnpm9", "pnpm-lock.yaml")],
            runner::resolve_cloud_node_portal_fixture,
            true,
            Policy::Fixture,
        );
    }

    #[test]
    #[ignore = "explicit direct public Linux pnpm runtime and portal qualification; no synthetic routing"]
    #[cfg(target_os = "linux")]
    fn actual_linux_pnpm_direct_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::PnpmV9, "pnpm9", "pnpm-lock.yaml")],
            runner::resolve_installed,
            false,
            Policy::Production,
        );
    }

    #[test]
    #[ignore = "explicit direct public Linux Yarn Classic runtime and portal qualification; no synthetic routing"]
    #[cfg(target_os = "linux")]
    fn actual_linux_yarn_classic_direct_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::YarnClassic, "yarn-classic", "yarn.lock")],
            runner::resolve_installed,
            false,
            Policy::Production,
        );
    }
    #[test]
    #[ignore = "explicit direct public Linux Bun runtime and portal qualification; no synthetic routing"]
    #[cfg(target_os = "linux")]
    fn actual_linux_bun_direct_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        actual_local_portal_exact_selected_flow(
            &[(Adapter::BunText, "bun", "bun.lock")],
            runner::resolve_installed,
            false,
            Policy::Production,
        );
    }

    #[test]
    #[ignore = "explicit direct public Linux Berry archive-bound runtime and portal qualification"]
    #[cfg(target_os = "linux")]
    fn actual_linux_yarn_berry_direct_local_portal_exact_selected_flow() {
        assert_eq!(
            std::env::var("BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST").as_deref(),
            Ok("1")
        );
        assert!(Policy::Production.allowed(Adapter::YarnBerry));
        actual_local_portal_exact_selected_flow(
            &[(Adapter::YarnBerry, "yarn-berry", "yarn.lock")],
            runner::resolve_installed,
            false,
            Policy::Production,
        );
    }
    #[cfg(any(windows, target_os = "linux"))]
    fn actual_local_portal_exact_selected_flow(
        adapters: &[(Adapter, &str, &str)],
        resolve: impl Fn(&Store, &str) -> Result<runner::ResolvedCandidate> + Copy,
        indexed_recovery: bool,
        policy: Policy,
    ) {
        use crate::{
            approval::{self, Selection},
            composer, nuget, repository,
            scan::{self, Lookup, Metadata, ScanLookups},
        };
        use std::{fs, path::Path, time::Duration};
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24");
        for &(adapter, manager, lock_name) in adapters {
            let t = tempfile::tempdir().unwrap();
            let repo = t.path().join("repo");
            fs::create_dir(&repo).unwrap();
            for args in [
                vec!["init", "-b", "main"],
                vec!["config", "user.name", "Synthetic"],
                vec!["config", "user.email", "fixture@example.invalid"],
                vec!["config", "core.autocrlf", "false"],
            ] {
                repository::git(&repo, &args).unwrap();
            }
            let m = fs::read(root.join(manager).join("before-manifest.json")).unwrap();
            let l = fs::read(root.join(manager).join(format!("before-{lock_name}"))).unwrap();
            fs::write(repo.join("package.json"), &m).unwrap();
            fs::write(repo.join(lock_name), &l).unwrap();
            repository::git(&repo, &["add", "package.json", lock_name]).unwrap();
            repository::git(
                &repo,
                &["commit", "-m", "approved synthetic local portal fixture"],
            )
            .unwrap();
            let store = Store::new(&t.path().join("state")).unwrap();
            let names = vec!["is-number".into(), "escape-string-regexp".into()];
            let input = project::Input {
                id: "synthetic".into(),
                name: "Synthetic".into(),
                repo: repo.clone(),
                default_branch: "main".into(),
                branches: vec!["main".into()],
                public_npm: adapter == Adapter::PnpmV9,
                allowed_scopes: if adapter == Adapter::PnpmV9 {
                    names.clone()
                } else {
                    vec![]
                },
                public_composer_packages: vec![],
                public_yarn_packages: if matches!(
                    adapter,
                    Adapter::YarnClassic | Adapter::YarnBerry
                ) {
                    names.clone()
                } else {
                    vec![]
                },
                public_bun_packages: if adapter == Adapter::BunText {
                    names.clone()
                } else {
                    vec![]
                },
                public_nuget_packages: vec![],
                public_nested_npm: false,
                notifications: None,
            };
            let (binding, _) =
                project::save(&store, input.clone(), false, "REGISTER PROJECT synthetic").unwrap();
            let fetch = |name: &str| match name {
                "is-number" => Ok(Metadata {
                    versions: vec!["6.0.0".into(), "7.0.0".into()],
                    latest: Some("7.0.0".into()),
                    source: Some("approved public fixture".into()),
                }),
                "escape-string-regexp" => Ok(Metadata {
                    versions: vec!["4.0.0".into()],
                    latest: Some("4.0.0".into()),
                    source: Some("approved public fixture".into()),
                }),
                _ => panic!("unexpected fixture package"),
            };
            let lookup = || Lookup::Public {
                allowed_scopes: &names,
                fetch: &fetch,
            };
            let mut report = scan::scan_with_lookups(
                &repo,
                "main",
                false,
                ScanLookups {
                    root: if adapter == Adapter::PnpmV9 {
                        lookup()
                    } else {
                        Lookup::None
                    },
                    composer: composer::Lookup::None,
                    nested: Lookup::None,
                    yarn: if matches!(adapter, Adapter::YarnClassic | Adapter::YarnBerry) {
                        lookup()
                    } else {
                        Lookup::None
                    },
                    bun: if adapter == Adapter::BunText {
                        lookup()
                    } else {
                        Lookup::None
                    },
                    nuget: nuget::Lookup::None,
                },
            )
            .unwrap();
            report.project = Some(binding);
            let (scan_id, _) = approval::store_report(&store, report.clone()).unwrap();
            let eligibility = report_scope(&store, &scan_id, &report, true).unwrap();
            assert_eq!(
                eligibility["eligible"],
                json!(Policy::Production.allowed(adapter))
            );
            assert_eq!(eligibility["adapter"], json!(adapter));
            assert_eq!(eligibility["scanId"], scan_id);
            assert_eq!(eligibility["branch"], "main");
            assert!(
                eligibility["packageManager"].is_string() && eligibility["lockKind"].is_string()
            );
            let selection = [Selection {
                id: "dependencies:is-number".into(),
                target: Some("7.0.0".into()),
            }];
            if indexed_recovery {
                #[cfg(target_os = "linux")]
                {
                    assert_eq!(adapter, Adapter::PnpmV9);
                    indexed_portal_recovery(
                        &store,
                        &t.path().join("state"),
                        &repo,
                        &scan_id,
                        &selection,
                        [&m, &l],
                        resolve,
                    );
                    continue;
                }
                #[cfg(not(target_os = "linux"))]
                unreachable!("Linux-only indexed recovery fixture");
            }
            let draft = || intent::record_intent(&store, &scan_id, adapter, &selection).unwrap();
            let (id, plan) = draft();
            let fingerprint = intent::runtime_preview(&store, "synthetic", &id)
                .unwrap()
                .fingerprint()
                .unwrap();
            let req = |id: &str, fingerprint: &str| PrepareRequest {
                project_id: "synthetic".into(),
                branch: "main".into(),
                intent_id: id.into(),
                confirmation: format!("PREPARE UPGRADES {}", prefix(id).unwrap()),
                runtime_fingerprint: fingerprint.into(),
                runtime_confirmation: format!("TRUST RUNTIME {}", prefix(fingerprint).unwrap()),
                trusted_checks_confirmation: Some(format!(
                    "RUN TRUSTED CHECKS {}",
                    prefix(id).unwrap()
                )),
            };
            let never = |_: &Store, _: &str| -> Result<runner::ResolvedCandidate> {
                panic!("rejected request reached resolver")
            };
            if !Policy::Production.allowed(adapter) {
                assert!(
                    prepare_with(&store, req(&id, &fingerprint), Policy::Production, never)
                        .is_err()
                );
            }
            let mut rejected = req(&id, &fingerprint);
            rejected.confirmation.clear();
            assert!(prepare_with(&store, rejected, Policy::Production, never).is_err());
            assert!(intent_status(&store, "wrong", "main", &id).is_err());
            let mut wrong = req(&id, &fingerprint);
            wrong.branch = "other".into();
            assert!(prepare_with(&store, wrong, policy, never).is_err());
            let mut canceled = req(&id, &fingerprint);
            canceled.confirmation.clear();
            assert!(prepare_with(&store, canceled, policy, never).is_err());
            let mut canceled_checks = req(&id, &fingerprint);
            canceled_checks.trusted_checks_confirmation = Some("cancel".into());
            assert!(prepare_with(&store, canceled_checks, policy, never).is_err());
            assert!(prepare_with(&store, req(&id, &"0".repeat(64)), policy, never).is_err());
            let mut expired = plan.clone();
            expired.created_at_ms = 1;
            expired.expires_at_ms = 1 + 30 * 60 * 1000;
            let expired_id = store.put(state::UPGRADE_INTENTS, &expired).unwrap();
            assert_eq!(
                intent_status(&store, "synthetic", "main", &expired_id).unwrap()["status"],
                "expired"
            );
            assert!(prepare_with(&store, req(&expired_id, &fingerprint), policy, never).is_err());
            let mut dirty = m.clone();
            dirty.push(b'\n');
            fs::write(repo.join("package.json"), &dirty).unwrap();
            assert!(prepare_with(&store, req(&id, &fingerprint), policy, never).is_err());
            fs::write(repo.join("package.json"), &m).unwrap();
            assert_eq!(
                intent_status(&store, "synthetic", "main", &id).unwrap()["status"],
                "not_started"
            );
            // A source change after portal consent but before core execution cannot
            // consume network/execute a resolver approval against different bytes.
            assert!(
                prepare_with(&store, req(&id, &fingerprint), policy, |s, r| {
                    fs::write(repo.join("package.json"), &dirty).unwrap();
                    resolve(s, r)
                })
                .is_err()
            );
            fs::write(repo.join("package.json"), &m).unwrap();
            assert_eq!(
                intent_status(&store, "synthetic", "main", &id).unwrap()["status"],
                "failed"
            );
            assert!(prepare_with(&store, req(&id, &fingerprint), policy, never).is_err());
            std::thread::sleep(Duration::from_millis(2));
            let (fresh, _) = draft();
            assert_ne!(fresh, id);
            let view = prepare_with(&store, req(&fresh, &fingerprint), policy, resolve).unwrap();
            assert_eq!(view["status"], "validated", "{manager}: {}", view["note"]);
            let cid = view["candidateId"].as_str().unwrap();
            let validation = view["validationId"].as_str().unwrap();
            // Signed synthetic alternate artifact ID with no portal marker: cannot approve,
            // and must not disclose status after registration changes.
            let mut unapproved: Value = store.get(state::UPGRADE_PREPARED, cid).unwrap();
            unapproved["note"] = json!("fixture-only unapproved signed clone");
            let unapproved_id = store.put(state::UPGRADE_PREPARED, &unapproved).unwrap();
            assert_eq!(
                candidate_status(&store, "synthetic", "main", &unapproved_id).unwrap()["status"],
                "not_started"
            );
            assert!(
                approve_with(
                    &store,
                    "synthetic",
                    "main",
                    &unapproved_id,
                    &format!("APPROVE CANDIDATE {}", prefix(validation).unwrap()),
                    policy
                )
                .is_err()
            );
            assert_eq!(
                intent_status(&store, "synthetic", "main", &fresh).unwrap()["candidateId"],
                cid
            );
            assert!(prepare_with(&store, req(&fresh, &fingerprint), policy, never).is_err());
            assert!(
                approve_with(
                    &store,
                    "synthetic",
                    "wrong",
                    cid,
                    &format!("APPROVE CANDIDATE {}", prefix(validation).unwrap()),
                    policy
                )
                .is_err()
            );
            assert!(approve_with(&store, "synthetic", "main", cid, "cancel", policy).is_err());
            let confirm = format!("APPROVE CANDIDATE {}", prefix(validation).unwrap());
            let approval =
                approve_with(&store, "synthetic", "main", cid, &confirm, policy).unwrap();
            let receipt = approval["receiptId"].as_str().unwrap();
            assert_eq!(
                candidate_status(&store, "synthetic", "main", cid).unwrap()["receiptId"],
                receipt
            );
            assert!(approve_with(&store, "synthetic", "main", cid, &confirm, policy).is_err());
            assert!(candidate_status(&store, "wrong", "main", cid).is_err());
            let wrong = "0".repeat(64);
            assert!(
                apply_with(
                    &store,
                    "synthetic",
                    "main",
                    cid,
                    &wrong,
                    &format!("APPLY CANDIDATE {}", prefix(&wrong).unwrap()),
                    policy
                )
                .is_err()
            );
            assert!(
                apply_with(&store, "synthetic", "main", cid, receipt, "cancel", policy).is_err()
            );
            assert_eq!(fs::read(repo.join("package.json")).unwrap(), m);
            assert_eq!(fs::read(repo.join(lock_name)).unwrap(), l);
            let prepared = runner::open_prepared(&store, cid).unwrap();
            let apply_confirmation = format!("APPLY CANDIDATE {}", prefix(receipt).unwrap());
            assert_eq!(
                apply_with(
                    &store,
                    "synthetic",
                    "main",
                    cid,
                    receipt,
                    &apply_confirmation,
                    policy
                )
                .unwrap()["status"],
                "applied_local"
            );
            let applied_status = candidate_status(&store, "synthetic", "main", cid).unwrap();
            assert_eq!(applied_status["status"], "applied_local");
            assert_eq!(applied_status["recoveryAvailable"], false);
            let recovery_confirmation = format!("RECOVER CANDIDATE {}", prefix(receipt).unwrap());
            assert!(
                transaction::recover_for_project(
                    &store,
                    "synthetic",
                    "wrong",
                    receipt,
                    &recovery_confirmation,
                )
                .is_err()
            );
            assert!(
                transaction::recover_for_project(
                    &store,
                    "synthetic",
                    "main",
                    receipt,
                    &recovery_confirmation,
                )
                .is_err()
            );
            // Applied bytes must be the exact signed candidate. The historical
            // manifest uses original key ordering, while preparation emits
            // canonical JSON; compare the complete strict value separately.
            let applied_manifest = fs::read(repo.join("package.json")).unwrap();
            let applied_lock = fs::read(repo.join(lock_name)).unwrap();
            assert_eq!(applied_manifest, prepared.manifest);
            assert_eq!(applied_lock, prepared.lock);
            assert_eq!(
                crate::upgrade_pnpm::strict_json(&applied_manifest).unwrap(),
                crate::upgrade_pnpm::strict_json(
                    &fs::read(root.join(manager).join("after-manifest.json")).unwrap()
                )
                .unwrap()
            );
            assert_eq!(
                applied_lock,
                fs::read(root.join(manager).join(format!("after-{lock_name}"))).unwrap()
            );
            assert!(
                apply_with(
                    &store,
                    "synthetic",
                    "main",
                    cid,
                    receipt,
                    &apply_confirmation,
                    policy
                )
                .is_err()
            );
            assert_eq!(
                String::from_utf8(repository::git(&repo, &["diff", "--name-only"]).unwrap())
                    .unwrap()
                    .lines()
                    .collect::<std::collections::BTreeSet<_>>(),
                [lock_name, "package.json"].into_iter().collect()
            );
            let old_binding = project::get(&store, "synthetic").unwrap().0;
            let (new_binding, _) =
                project::save(&store, input, true, "REPLACE PROJECT synthetic").unwrap();
            assert_ne!(old_binding, new_binding);
            assert!(intent_status(&store, "synthetic", "main", &fresh).is_err());
            assert!(candidate_status(&store, "synthetic", "main", cid).is_err());
            assert!(candidate_status(&store, "synthetic", "main", &unapproved_id).is_err());
            println!(
                "{manager}: direct synthetic local portal consent, signed validation, exact apply, replay and stale registration status PASS"
            );
        }
    }
    #[cfg(target_os = "linux")]
    fn indexed_portal_recovery(
        store: &Store,
        state_path: &std::path::Path,
        repo: &std::path::Path,
        scan_id: &str,
        selection: &[crate::approval::Selection],
        before: [&[u8]; 2],
        resolve: impl FnOnce(&Store, &str) -> Result<runner::ResolvedCandidate>,
    ) {
        use std::fs;
        let [before_m, before_l] = before;
        let initial = operation_status(store, "synthetic", "main").unwrap();
        assert_eq!(initial["status"], "none");
        assert_eq!(initial["canStart"], true);
        let (intent_id, _) = {
            let guard = BranchLease::acquire(store, "synthetic", "main").unwrap();
            let (id, plan) = guard
                .record_draft(store, scan_id, Adapter::PnpmV9, selection)
                .unwrap();
            assert!(BranchLease::acquire(store, "synthetic", "main").is_err());
            guard.require_intent(store, &id).unwrap();
            assert!(guard.require_intent(store, &"0".repeat(64)).is_err());
            assert!(
                guard
                    .record_draft(store, scan_id, Adapter::PnpmV9, selection)
                    .is_err()
            );
            (id, plan)
        };
        let reserved = operation_status(store, "synthetic", "main").unwrap();
        assert_eq!(reserved["intentId"], intent_id);
        assert_eq!(reserved["canStart"], false);
        let fingerprint = {
            let guard = BranchLease::acquire(store, "synthetic", "main").unwrap();
            guard.require_intent(store, &intent_id).unwrap();
            intent::runtime_preview(store, "synthetic", &intent_id)
                .unwrap()
                .fingerprint()
                .unwrap()
        };
        let view = {
            let guard = BranchLease::acquire(store, "synthetic", "main").unwrap();
            guard.require_intent(store, &intent_id).unwrap();
            prepare_with(
                store,
                PrepareRequest {
                    project_id: "synthetic".into(),
                    branch: "main".into(),
                    intent_id: intent_id.clone(),
                    confirmation: format!("PREPARE UPGRADES {}", prefix(&intent_id).unwrap()),
                    runtime_fingerprint: fingerprint.clone(),
                    runtime_confirmation: format!(
                        "TRUST RUNTIME {}",
                        prefix(&fingerprint).unwrap()
                    ),
                    trusted_checks_confirmation: Some(format!(
                        "RUN TRUSTED CHECKS {}",
                        prefix(&intent_id).unwrap()
                    )),
                },
                Policy::Fixture,
                resolve,
            )
            .unwrap()
        };
        assert_eq!(view["status"], "validated");
        let cid = view["candidateId"].as_str().unwrap();
        let validation = view["validationId"].as_str().unwrap();
        let approved = {
            let guard = BranchLease::acquire(store, "synthetic", "main").unwrap();
            guard.require_candidate(store, cid).unwrap();
            assert!(guard.require_candidate(store, &"0".repeat(64)).is_err());
            approve_with(
                store,
                "synthetic",
                "main",
                cid,
                &format!("APPROVE CANDIDATE {}", prefix(validation).unwrap()),
                Policy::Fixture,
            )
            .unwrap()
        };
        let receipt = approved["receiptId"].as_str().unwrap();
        let candidate = runner::open_prepared(store, cid).unwrap();
        {
            let guard = BranchLease::acquire(store, "synthetic", "main").unwrap();
            guard.require_candidate(store, cid).unwrap();
            let _lease = store.operation_lease(CANDIDATES, cid).unwrap();
            let (marker, mut job) = store
                .named_get::<CandidateState>(CANDIDATES, cid)
                .unwrap()
                .unwrap();
            assert_eq!(job.status, "approved");
            assert_eq!(job.receipt_id.as_deref(), Some(receipt));
            // Mirror the durable applying CAS, then simulate process loss after
            // the first exact replacement using the core fixture-only hook.
            job.status = "applying".into();
            store
                .named_save(CANDIDATES, cid, &job, Some(&marker))
                .unwrap();
            let err = runner::interrupt_pnpm_portal_application_fixture(
                store,
                cid,
                receipt,
                &format!("APPLY CANDIDATE {}", prefix(receipt).unwrap()),
            )
            .unwrap_err();
            assert!(err.to_string().contains("Synthetic interruption"));
        }
        assert_eq!(
            fs::read(repo.join("package.json")).unwrap(),
            candidate.manifest
        );
        assert_eq!(fs::read(repo.join("pnpm-lock.yaml")).unwrap(), before_l);
        // A fresh Store reads the durable branch index and sealed journal, no
        // in-memory portal state or installed-runtime rediscovery required.
        let reopened = Store::new(state_path).unwrap();
        let pending = operation_status(&reopened, "synthetic", "main").unwrap();
        assert_eq!(pending["status"], "recovery_required");
        assert_eq!(pending["recoveryAvailable"], true);
        assert_eq!(pending["canRetire"], false);
        assert_eq!(pending["canStart"], false);
        assert_eq!(pending["receiptId"], receipt);
        {
            let guard = BranchLease::acquire(&reopened, "synthetic", "main").unwrap();
            assert!(
                guard
                    .record_draft(&reopened, scan_id, Adapter::PnpmV9, selection)
                    .is_err()
            );
        }
        assert!(
            operation_retire(
                &reopened,
                "synthetic",
                "main",
                pending["operationId"].as_str().unwrap(),
                &format!(
                    "RETIRE UPGRADE {}",
                    prefix(pending["operationId"].as_str().unwrap()).unwrap()
                ),
            )
            .is_err()
        );
        let phrase = format!("RECOVER CANDIDATE {}", prefix(receipt).unwrap());
        assert!(
            transaction::recover_for_project(&reopened, "synthetic", "wrong", receipt, &phrase)
                .is_err()
        );
        assert!(
            transaction::recover_for_project(&reopened, "synthetic", "main", receipt, "cancel")
                .is_err()
        );
        transaction::recover_for_project(&reopened, "synthetic", "main", receipt, &phrase).unwrap();
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), before_m);
        assert_eq!(fs::read(repo.join("pnpm-lock.yaml")).unwrap(), before_l);
        assert!(
            crate::repository::git(repo, &["status", "--porcelain"])
                .unwrap()
                .is_empty()
        );
        let terminal = operation_status(&reopened, "synthetic", "main").unwrap();
        assert_eq!(terminal["status"], "terminal");
        assert_eq!(terminal["candidateStatus"], "rolled_back");
        assert_eq!(terminal["recoveryAvailable"], false);
        assert_eq!(terminal["canRetire"], true);
        assert!(
            transaction::recover_for_project(&reopened, "synthetic", "main", receipt, &phrase)
                .is_err()
        );
        let op = terminal["operationId"].as_str().unwrap();
        operation_retire(
            &reopened,
            "synthetic",
            "main",
            op,
            &format!("RETIRE UPGRADE {}", prefix(op).unwrap()),
        )
        .unwrap();
        let guard = BranchLease::acquire(&reopened, "synthetic", "main").unwrap();
        assert!(
            guard
                .record_draft(&reopened, scan_id, Adapter::PnpmV9, selection)
                .is_err()
        );
        println!(
            "Actual Linux pnpm indexed portal interruption, restart recovery, exact byte rollback and retirement PASS"
        );
    }
}
