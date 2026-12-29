//! Dormant branch-level operation index; original registration remains signed.
//! All production alternate adapter gates remain disabled.
use super::{
    Adapter, CANDIDATES, CandidateState, INTENTS, IntentState, intent, prefix, runner, scope,
    transaction, try_operation_lease,
};
use crate::{
    Result, approval, project, scan,
    state::{self, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const BRANCHES: &str = "upgrade-portal-branches";
const MAX_RECORDS: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BranchOperation {
    project: project::Binding,
    branch: String,
    scan_id: String,
    intent_id: String,
    repo: std::path::PathBuf,
    commit: String,
    retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at_ms: Option<u64>,
}

fn key(project_id: &str, branch: &str) -> Result<String> {
    if project_id.is_empty()
        || project_id.len() > 128
        || branch.is_empty()
        || branch.len() > 1024
        || project_id.contains('\0')
        || branch.contains('\0')
    {
        return Err("Invalid upgrade operation scope".into());
    }
    // JSON framing, not ambiguous delimiter concatenation.
    Ok(scan::hash(&serde_json::to_vec(&[project_id, branch])?))
}

fn pointer(
    store: &Store,
    project_id: &str,
    branch: &str,
) -> Result<Option<(String, BranchOperation)>> {
    let value = store.named_get::<BranchOperation>(BRANCHES, &key(project_id, branch)?)?;
    if let Some((_, op)) = &value {
        scope(&op.project, &op.branch, project_id, branch)?;
        prefix(&op.intent_id)?;
        prefix(&op.scan_id)?;
        let reserved = op
            .reserved_at_ms
            .ok_or("Branch operation reservation timestamp unavailable")?;
        if op.retired != op.retired_at_ms.is_some()
            || op.retired_at_ms.is_some_and(|retired| retired < reserved)
        {
            return Err("Inconsistent signed operation timestamps".into());
        }
    }
    Ok(value)
}

fn bounded_ids(store: &Store, kind: &str) -> Result<Vec<String>> {
    let ids = store.artifact_ids(kind)?;
    if ids.len() > MAX_RECORDS {
        return Err("Upgrade state inventory exceeds review bound".into());
    }
    Ok(ids)
}

// Prior v3 could leave an immutable intent without a branch pointer.
// Do not automatically ignore/migrate historical artifacts. Explicit signed
// receipt recovery is still accessible, even after re-registration.
fn has_legacy_intent(store: &Store, project_id: &str, branch: &str) -> Result<bool> {
    for id in bounded_ids(store, state::UPGRADE_INTENTS)? {
        let p: intent::Intent = store.get(state::UPGRADE_INTENTS, &id)?;
        if p.project.id == project_id && p.scope.branch == branch {
            return Ok(true);
        }
    }
    for id in bounded_ids(store, state::UPGRADE_PREPARED)? {
        let review = runner::prepared_scope(store, &id)?;
        if review.scope.branch == branch
            && review
                .intent
                .as_ref()
                .is_some_and(|b| b.project.id == project_id)
        {
            return Ok(true);
        }
    }
    // An orphan preparation receipt cannot be assigned a branch if its intent
    // file is gone. Block the project's new drafts, rather than infer absence.
    for id in bounded_ids(store, state::UPGRADE_PREPARE_RECEIPTS)? {
        let receipt: intent::PrepareReceipt = store.get(state::UPGRADE_PREPARE_RECEIPTS, &id)?;
        if receipt.project.id == project_id
            && !store.artifact_present(state::UPGRADE_INTENTS, &receipt.intent_id)?
        {
            return Ok(true);
        }
    }
    transaction::legacy_receipt_exists_for_branch(store, project_id, branch)
}

pub(crate) struct BranchLease {
    project_id: String,
    branch: String,
    key: String,
    _lease: state::FileLease,
}
impl BranchLease {
    pub(crate) fn acquire(store: &Store, project_id: &str, branch: &str) -> Result<Self> {
        let key = key(project_id, branch)?;
        let lease = store.operation_lease(BRANCHES, &key)?;
        Ok(Self {
            project_id: project_id.into(),
            branch: branch.into(),
            key,
            _lease: lease,
        })
    }
    pub(crate) fn ensure_start(&self, store: &Store, scan_id: &str) -> Result<()> {
        self.ensure_start_at(store, scan_id, approval::now_ms()?)
    }
    fn ensure_start_at(&self, store: &Store, scan_id: &str, now: u64) -> Result<()> {
        match pointer(store, &self.project_id, &self.branch)? {
            Some((_, op)) if op.retired => {
                let retired = op.retired_at_ms.ok_or("Verified retirement timestamp unavailable")?;
                let stored: approval::StoredScan = store.get(state::SCANS, scan_id)?;
                if scan_id == op.scan_id || now < retired || stored.created_at_ms <= retired
                    || stored.created_at_ms > now
                    || stored.report.scope.branch != self.branch
                    || stored.report.project.as_ref().map(|b| b.id.as_str()) != Some(self.project_id.as_str()) {
                    return Err("A new signed scan made after the verified retirement time is required; check system clock".into());
                }
                Ok(())
            },
            Some(_) => Err("Resolve or explicitly retire the saved branch operation and recheck before a new draft".into()),
            None if has_legacy_intent(store,&self.project_id,&self.branch)? =>
                Err("Unindexed historical intent exists; inspect saved operation or recover its exact signed receipt".into()),
            None => Ok(()),
        }
    }
    pub(crate) fn record_draft(
        &self,
        store: &Store,
        scan_id: &str,
        adapter: Adapter,
        selections: &[approval::Selection],
    ) -> Result<(String, intent::Intent)> {
        self.ensure_start(store, scan_id)?;
        let plan = intent::derive(store, scan_id, adapter, selections, approval::now_ms()?)?;
        scope(
            &plan.project,
            &plan.scope.branch,
            &self.project_id,
            &self.branch,
        )?;
        // Reserve the exact prospective artifact ID BEFORE immutable put.
        let id = Store::prospective_id(state::UPGRADE_INTENTS, &plan)?;
        let previous = pointer(store, &self.project_id, &self.branch)?;
        let marker = BranchOperation {
            project: plan.project.clone(),
            branch: self.branch.clone(),
            scan_id: scan_id.into(),
            intent_id: id.clone(),
            repo: plan.scope.repo.clone(),
            commit: plan.scope.commit.clone(),
            retired: false,
            reserved_at_ms: Some(plan.created_at_ms),
            retired_at_ms: None,
        };
        store.named_save(
            BRANCHES,
            &self.key,
            &marker,
            previous.as_ref().map(|(id, _)| id.as_str()),
        )?;
        if store.put(state::UPGRADE_INTENTS, &plan)? != id {
            return Err("Reserved upgrade intent identity differs".into());
        }
        Ok((id, plan))
    }
    pub(crate) fn require_intent(&self, store: &Store, id: &str) -> Result<()> {
        let (_, op) =
            pointer(store, &self.project_id, &self.branch)?.ok_or("No branch operation")?;
        if op.retired
            || op.intent_id != id
            || project::get(store, &self.project_id)?.0 != op.project
            || verified_plan(store, &op)?.is_none()
        {
            return Err("Intent is not the current authorized branch operation".into());
        }
        Ok(())
    }
    pub(crate) fn require_candidate(&self, store: &Store, id: &str) -> Result<()> {
        active_candidate(store, &self.project_id, &self.branch, id)
    }
}

// Read-only capability check is not application authorization.
pub(super) fn active_candidate(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
) -> Result<()> {
    let (_, op) = pointer(store, project_id, branch)?.ok_or("No branch operation")?;
    let signed = runner::prepared_scope(store, id)?;
    let binding = signed.intent.as_ref().ok_or("Unbound candidate")?;
    scope(&binding.project, &signed.scope.branch, project_id, branch)?;
    if op.retired
        || op.intent_id != binding.intent_id
        || op.project != binding.project
        || signed.scope.repo != op.repo
        || signed.scope.commit != op.commit
        || project::get(store, project_id)?.0 != op.project
        || verified_plan(store, &op)?.is_none()
    {
        return Err("Candidate is not the current authorized branch operation".into());
    }
    let (_, job) = store
        .named_get::<IntentState>(INTENTS, &op.intent_id)?
        .ok_or("Branch intent has no completed preparation")?;
    if job.status != "prepared"
        || job.project != op.project
        || job.branch != op.branch
        || job.candidate_id.as_deref() != Some(id)
    {
        return Err("Candidate does not match the exact branch preparation".into());
    }
    Ok(())
}

fn valid_preparation_marker(status: &str, has_candidate: bool) -> bool {
    matches!(status, "preparing" | "prepared" | "failed") && (status == "prepared") == has_candidate
}

fn retirement_timestamp(reserved: u64, assessed: u64, current: u64) -> Result<u64> {
    if assessed < reserved || current < assessed {
        return Err("System clock rolled back during signed retirement assessment".into());
    }
    Ok(current)
}

fn unstarted_phase(now: u64, created: u64, expires: u64) -> &'static str {
    if now < created || expires <= created {
        "clock_unavailable"
    } else if now < expires {
        "not_started"
    } else {
        "expired"
    }
}

fn view(project_id: &str, branch: &str, status: &str) -> Value {
    json!({"projectId":project_id,"branch":branch,"status":status,
        "canStart":false,"canRetire":false,"recoveryAvailable":false})
}

struct Inspection {
    view: Value,
    assessed_at_ms: u64,
    // Hold through retirement CAS: branch, intent/candidate, project, worktree.
    _leases: Vec<state::FileLease>,
}
fn verified_plan(store: &Store, op: &BranchOperation) -> Result<Option<intent::Intent>> {
    if !store.artifact_present(state::UPGRADE_INTENTS, &op.intent_id)? {
        return Ok(None);
    }
    let plan: intent::Intent = store.get(state::UPGRADE_INTENTS, &op.intent_id)?;
    if plan.project != op.project
        || plan.scan_id != op.scan_id
        || plan.scope.branch != op.branch
        || plan.scope.repo != op.repo
        || plan.scope.commit != op.commit
        || op.reserved_at_ms != Some(plan.created_at_ms)
    {
        return Err("Reserved intent scope differs".into());
    }
    Ok(Some(plan))
}

fn inspect_locked(
    store: &Store,
    guard: &BranchLease,
    id: &str,
    op: &BranchOperation,
) -> Result<Inspection> {
    // All receipt/intent expiry decisions use the same checked wall-clock.
    // Retirement rechecks this lower bound immediately before the signed CAS.
    let checked_now = approval::now_ms()?;
    let mut v = view(&guard.project_id, &guard.branch, "active");
    v["operationId"] = json!(id);
    v["scanId"] = json!(op.scan_id);
    v["originalRepo"] = json!(op.repo);
    v["originalCommit"] = json!(op.commit);
    if op.retired {
        let current = project::get(store, &guard.project_id)?;
        let retired = op
            .retired_at_ms
            .ok_or("Verified retirement timestamp unavailable")?;
        v["status"] = json!("none");
        v["retiredAtMs"] = json!(retired);
        v["freshScanRequired"] = json!(true);
        v["canStart"] = json!(checked_now >= retired && current.1.branches.contains(&guard.branch));
        if checked_now < retired {
            v["note"] = json!("System clock precedes verified retirement. New drafts are blocked.");
        }
        return Ok(Inspection {
            view: v,
            assessed_at_ms: checked_now,
            _leases: vec![],
        });
    }
    let Some(intent_lease) = try_operation_lease(store, INTENTS, &op.intent_id)? else {
        return Ok(Inspection {
            view: v,
            assessed_at_ms: checked_now,
            _leases: vec![],
        });
    };
    let mut leases = vec![intent_lease];
    let plan = verified_plan(store, op)?;
    let job = store
        .named_get::<IntentState>(INTENTS, &op.intent_id)?
        .map(|(_, j)| j);
    if job
        .as_ref()
        .is_some_and(|j| j.project != op.project || j.branch != op.branch)
        || (plan.is_none() && job.is_some())
    {
        return Err("Saved intent marker scope differs".into());
    }
    let candidate_id = job.as_ref().and_then(|j| j.candidate_id.clone());
    if job
        .as_ref()
        .is_some_and(|j| !valid_preparation_marker(&j.status, j.candidate_id.is_some()))
    {
        return Err("Contradictory signed preparation marker".into());
    }
    let mut candidate_preparation_receipt = None;
    let candidate = if let Some(cid) = &candidate_id {
        let Some(lease) = try_operation_lease(store, CANDIDATES, cid)? else {
            return Ok(Inspection {
                view: v,
                assessed_at_ms: checked_now,
                _leases: leases,
            });
        };
        leases.push(lease);
        let review = runner::prepared_scope(store, cid)?;
        let binding = review.intent.as_ref().ok_or("Unbound saved candidate")?;
        if binding.intent_id != op.intent_id
            || binding.project != op.project
            || review.scope.branch != op.branch
            || review.scope.repo != op.repo
            || review.scope.commit != op.commit
        {
            return Err("Saved candidate scope differs".into());
        }
        candidate_preparation_receipt = Some(binding.receipt_id.clone());
        Some((
            cid.clone(),
            Store::prospective_id(state::UPGRADE_REVIEWS, &review)?,
            store
                .named_get::<CandidateState>(CANDIDATES, cid)?
                .map(|(_, j)| j),
        ))
    } else {
        None
    };
    let Some(project_lease) = try_operation_lease(store, "projects", &guard.project_id)? else {
        return Ok(Inspection {
            view: v,
            assessed_at_ms: checked_now,
            _leases: leases,
        });
    };
    leases.push(project_lease);
    // Distinguish a genuinely absent profile from corrupt signed registration.
    let current = match store.named_get::<project::Profile>("projects", &guard.project_id)? {
        Some(_) => Some(project::get(store, &guard.project_id)?.0),
        None => None,
    };
    let binding_current = current.as_ref() == Some(&op.project);
    // Search actual signed receipts, not only the portal marker; receipt may
    // have persisted before the marker and response.
    let receipts = transaction::portal_receipts_for_intent(
        store,
        &op.intent_id,
        &op.project,
        &op.branch,
        checked_now,
    )?;
    if receipts.len() > 1 {
        return Err("Multiple signed application receipts require manual review".into());
    }
    let mut prepare_count = 0usize;
    let mut active_unconsumed_prepare = false;
    let mut matched_candidate_prepare = false;
    for rid in bounded_ids(store, state::UPGRADE_PREPARE_RECEIPTS)? {
        let receipt: intent::PrepareReceipt = store.get(state::UPGRADE_PREPARE_RECEIPTS, &rid)?;
        if receipt.intent_id == op.intent_id {
            let p = plan
                .as_ref()
                .ok_or("Preparation receipt has no exact intent")?;
            if receipt.project != op.project
                || receipt.issued_at_ms < p.created_at_ms
                || receipt.issued_at_ms >= receipt.expires_at_ms
                || receipt.expires_at_ms != p.expires_at_ms
            {
                return Err("Preparation receipt scope differs".into());
            }
            let consumed = store.upgrade_prepare_consumed(&rid)?;
            if candidate_preparation_receipt.as_deref() == Some(rid.as_str()) {
                if !consumed {
                    return Err("Prepared candidate lacks consumed resolver receipt".into());
                }
                matched_candidate_prepare = true;
            }
            if !consumed && checked_now < receipt.expires_at_ms {
                active_unconsumed_prepare = true;
            }
            prepare_count += 1;
        }
    }
    if prepare_count > 1 {
        return Err("Multiple preparation receipts require manual review".into());
    }
    if prepare_count != 0 && job.is_none() {
        return Err("Preparation receipt lacks signed operation marker".into());
    }
    if candidate_preparation_receipt.is_some() && !matched_candidate_prepare {
        return Err("Prepared candidate lacks exact signed preparation receipt".into());
    }
    // Orphan candidate after a crash before completed marker is ambiguous.
    for cid in bounded_ids(store, state::UPGRADE_PREPARED)? {
        let review = runner::prepared_scope(store, &cid)?;
        if review
            .intent
            .as_ref()
            .is_some_and(|binding| binding.intent_id == op.intent_id)
            && candidate_id.as_deref() != Some(cid.as_str())
        {
            return Err("Prepared artifact exists without exact completed intent marker".into());
        }
    }
    if plan.is_none() && (!receipts.is_empty() || prepare_count != 0) {
        return Err("Reserved intent absent but receipt evidence exists".into());
    }
    if binding_current {
        v["intentId"] = json!(op.intent_id);
        v["candidateId"] = json!(candidate_id);
    }
    let intent_status = if plan.is_none() {
        "reserved_without_intent"
    } else {
        match job.as_ref().map(|j| j.status.as_str()) {
            Some("preparing") => "failed",
            Some("prepared") => "prepared",
            Some("failed") => "failed",
            Some(_) => return Err("Unknown saved preparation state".into()),
            None => {
                let plan = plan.as_ref().ok_or("Reserved intent unavailable")?;
                unstarted_phase(checked_now, plan.created_at_ms, plan.expires_at_ms)
            }
        }
    };
    v["intentStatus"] = json!(intent_status);
    if (intent_status == "prepared") != candidate.is_some() {
        return Err("Resolved candidate contradicts signed preparation state".into());
    }
    if let Some((cid, review_id, marker)) = &candidate {
        if let Some(j) = marker {
            if j.project != op.project
                || j.branch != op.branch
                || &j.review_id != review_id
                || !matches!(
                    j.status.as_str(),
                    "approving"
                        | "approval_failed"
                        | "approved"
                        | "applying"
                        | "apply_failed"
                        | "applied_local"
                )
            {
                return Err("Candidate marker scope differs".into());
            }
            if j.receipt_id.as_deref() != receipts.first().map(|r| r.0.as_str())
                && !(j.status == "approving" && j.receipt_id.is_none() && receipts.len() == 1)
            {
                return Err("Candidate receipt marker differs".into());
            }
            if receipts
                .first()
                .is_some_and(|r| r.1 != j.review_id || r.2 != j.validation_id)
            {
                return Err("Candidate validation receipt differs".into());
            }
        } else if !receipts.is_empty() {
            return Err("Application receipt lacks candidate approval marker".into());
        }
        if binding_current {
            v["candidateId"] = json!(cid);
        }
    } else if !receipts.is_empty() {
        return Err("Application receipt lacks exact prepared candidate".into());
    }
    if let Some((receipt_id, review_id, _, phase)) = receipts.first() {
        let (_, candidate_review, marker) = candidate.as_ref().ok_or("Receipt candidate absent")?;
        if review_id != candidate_review {
            return Err("Application receipt belongs to another candidate".into());
        }
        let marker_status = marker.as_ref().map(|j| j.status.as_str()).unwrap_or("");
        // Core persists applying before receipt consumption. Unknown or
        // contradicting portal marker cannot authorize retirement/replay.
        let consistent = match *phase {
            "approved" | "expired" => matches!(
                marker_status,
                "approving" | "approved" | "applying" | "apply_failed"
            ),
            "applied_local" => {
                matches!(marker_status, "applying" | "apply_failed" | "applied_local")
            }
            "rolled_back" | "recovery_required" | "consumed_unsealed" => {
                matches!(marker_status, "applying" | "apply_failed")
            }
            _ => false,
        };
        if !consistent {
            return Err("Application receipt contradicts signed marker".into());
        }
        let actual = if *phase == "approved" && matches!(marker_status, "applying" | "apply_failed")
        {
            "interrupted_unconsumed"
        } else {
            *phase
        };
        v["candidateStatus"] = json!(actual);
        match actual {
            "recovery_required" => {
                v["status"] = json!("recovery_required");
                v["recoveryAvailable"] = json!(true);
                v["receiptId"] = json!(receipt_id);
                v["candidateId"] = json!(candidate_id);
            }
            "applied_local" | "rolled_back" => {
                v["status"] = json!("terminal");
                v["canRetire"] = json!(true);
                if binding_current {
                    v["receiptId"] = json!(receipt_id);
                }
            }
            "expired" => {
                v["status"] = json!("retirement_required");
                v["canRetire"] = json!(true);
            }
            "approved" if binding_current && marker_status == "approved" => {
                v["receiptId"] = json!(receipt_id);
            }
            "approved" | "interrupted_unconsumed" | "consumed_unsealed" => {
                v["status"] = json!("retirement_required");
            }
            _ => return Err("Unknown saved application state".into()),
        }
    } else {
        let marker = candidate
            .as_ref()
            .and_then(|(_, _, j)| j.as_ref())
            .map(|j| j.status.as_str());
        if marker.is_some_and(|s| !matches!(s, "approving" | "approval_failed")) {
            return Err("Application marker has no signed receipt".into());
        }
        if candidate.is_some() {
            v["candidateStatus"] = json!(if marker.is_some() {
                "approval_failed"
            } else {
                "not_started"
            });
        }
        v["status"] = json!("retirement_required");
        v["canRetire"] = json!(true);
        // Current unapproved candidate can still be explicitly reviewed.
        if binding_current
            && (intent_status == "not_started" || intent_status == "prepared" && marker.is_none())
        {
            v["status"] = json!("active");
        }
    }
    if intent_status == "clock_unavailable"
        || checked_now < op.reserved_at_ms.ok_or("Reservation time unavailable")?
    {
        v["canRetire"] = json!(false);
        if v["status"] != "recovery_required" {
            v["status"] = json!("retirement_required");
            v["note"] = json!(
                "System clock precedes the signed reservation; no new draft or retirement authorized."
            );
        }
    }
    if active_unconsumed_prepare {
        v["canRetire"] = json!(false);
        v["status"] = json!("retirement_required");
        v["note"] = json!(
            "Unconsumed resolver approval has not expired; no replacement draft or replay is authorized."
        );
    }
    // A journal may survive independently of the application receipt or
    // current registration. Hold the canonical original-worktree lease after
    // the project lease through retirement CAS. Never suppress valid recovery.
    if v["canRetire"] == true {
        let worktree_guard: Result<state::FileLease> = (|| {
            if dunce::canonicalize(&op.repo)? != op.repo {
                return Err("Original canonical worktree changed".into());
            }
            let lease = crate::transaction::lock_worktree(store, &op.repo)?;
            crate::transaction::ensure_worktree_clear(store, &op.repo)?;
            Ok(lease)
        })();
        match worktree_guard {
            Ok(lease) => leases.push(lease),
            Err(_) => {
                v["canRetire"] = json!(false);
                v["note"] = json!(
                    "Original worktree or its recovery journal is busy, unresolved or unavailable. Retirement is blocked."
                );
            }
        }
    }
    Ok(Inspection {
        view: v,
        assessed_at_ms: checked_now,
        _leases: leases,
    })
}

pub(crate) fn operation_status(store: &Store, project_id: &str, branch: &str) -> Result<Value> {
    let name = key(project_id, branch)?;
    let Some(lease) = try_operation_lease(store, BRANCHES, &name)? else {
        return Ok(view(project_id, branch, "active"));
    };
    let guard = BranchLease {
        project_id: project_id.into(),
        branch: branch.into(),
        key: name,
        _lease: lease,
    };
    let Some((id, op)) = pointer(store, project_id, branch)? else {
        let current = project::get(store, project_id)?;
        let legacy = has_legacy_intent(store, project_id, branch)?;
        let mut v = view(
            project_id,
            branch,
            if legacy {
                "retirement_required"
            } else {
                "none"
            },
        );
        v["canStart"] = json!(!legacy && current.1.branches.iter().any(|b| b == branch));
        if legacy {
            v["note"] = json!(
                "Historical unindexed intent exists; inspect explicit original receipt or seek support. No new draft allowed."
            );
        }
        return Ok(v);
    };
    Ok(inspect_locked(store, &guard, &id, &op)?.view)
}
pub(crate) fn operation_retire(
    store: &Store,
    project_id: &str,
    branch: &str,
    id: &str,
    confirmation: &str,
) -> Result<Value> {
    if confirmation != format!("RETIRE UPGRADE {}", prefix(id)?) {
        return Err("Exact separate retirement confirmation required".into());
    }
    let guard = BranchLease::acquire(store, project_id, branch)?;
    let (marker, mut op) = pointer(store, project_id, branch)?.ok_or("No branch operation")?;
    if marker != id || op.retired {
        return Err("Branch operation changed or already retired".into());
    }
    let inspection = inspect_locked(store, &guard, &marker, &op)?;
    if inspection.view["canRetire"] != true {
        return Err(
            "Branch operation has unresolved receipt, recovery, lease or state integrity".into(),
        );
    }
    let now = retirement_timestamp(
        op.reserved_at_ms.ok_or("Reservation time unavailable")?,
        inspection.assessed_at_ms,
        approval::now_ms()?,
    )?;
    op.retired = true;
    op.retired_at_ms = Some(now);
    store.named_save(BRANCHES, &guard.key, &op, Some(&marker))?;
    // Preserve signed intent/review/receipt/journal files. Do not disclose
    // old pre-consumption ID after profile changes.
    let mut response = json!({"status":"retired","projectId":project_id,"branch":branch,
        "operationId":marker,"retiredAtMs":now,"freshScanRequired":true});
    if inspection.view["intentId"].as_str() == Some(op.intent_id.as_str()) {
        response["intentId"] = json!(op.intent_id);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_clock_and_preparation_marker_consistency() {
        assert_eq!(retirement_timestamp(10, 20, 20).unwrap(), 20);
        assert_eq!(retirement_timestamp(10, 20, 21).unwrap(), 21);
        assert!(retirement_timestamp(10, 20, 19).is_err()); // still >= reservation, but rollback after assessment
        assert!(retirement_timestamp(10, 9, 11).is_err());
        assert!(valid_preparation_marker("prepared", true));
        assert!(valid_preparation_marker("preparing", false));
        assert!(valid_preparation_marker("failed", false));
        assert!(!valid_preparation_marker("prepared", false));
        assert!(!valid_preparation_marker("preparing", true));
        assert!(!valid_preparation_marker("failed", true));
        assert!(!valid_preparation_marker("unknown", false));
    }
    #[test]
    fn unstarted_clock_rollback_is_not_expiry() {
        assert_eq!(unstarted_phase(5, 10, 20), "clock_unavailable");
        assert_eq!(unstarted_phase(20, 10, 10), "clock_unavailable");
        assert_eq!(unstarted_phase(10, 10, 20), "not_started");
        assert_eq!(unstarted_phase(20, 10, 20), "expired");
    }

    #[test]
    fn stable_branch_key_is_unambiguous() {
        assert_ne!(key("a:b", "c").unwrap(), key("a", "b:c").unwrap());
        assert_ne!(key("a", "main").unwrap(), key("a", "feature/main").unwrap());
        assert!(key("a", "").is_err());
    }
    #[test]
    fn branch_lease_and_pointer_are_cross_store_single_use() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(&t.path().join("state")).unwrap();
        let other = Store::new(&t.path().join("state")).unwrap();
        let lease = BranchLease::acquire(&s, "demo", "main").unwrap();
        assert!(BranchLease::acquire(&other, "demo", "main").is_err());
        assert!(BranchLease::acquire(&other, "demo", "other").is_ok());
        let op = BranchOperation {
            project: project::Binding {
                id: "demo".into(),
                digest: "d".repeat(64),
            },
            branch: "main".into(),
            scan_id: "a".repeat(64),
            intent_id: "b".repeat(64),
            repo: dunce::canonicalize(t.path()).unwrap(),
            commit: "c".repeat(40),
            retired: false,
            reserved_at_ms: Some(1),
            retired_at_ms: None,
        };
        let id = s.named_save(BRANCHES, &lease.key, &op, None).unwrap();
        assert!(s.named_save(BRANCHES, &lease.key, &op, None).is_err());
        assert!(lease.ensure_start(&s, "e").is_err());
        assert!(lease.require_intent(&s, "other").is_err());
        drop(lease);
        let reopened = BranchLease::acquire(&other, "demo", "main").unwrap();
        assert_eq!(pointer(&other, "demo", "main").unwrap().unwrap().0, id);
        assert!(reopened.ensure_start(&other, "e").is_err());
    }

    #[test]
    fn crash_before_intent_retirement_requires_exact_cas_and_fresh_scan() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(&t.path().join("state")).unwrap();
        let lease = BranchLease::acquire(&s, "demo", "main").unwrap();
        let op = BranchOperation {
            project: project::Binding {
                id: "demo".into(),
                digest: "d".repeat(64),
            },
            branch: "main".into(),
            scan_id: "a".repeat(64),
            intent_id: "b".repeat(64),
            repo: dunce::canonicalize(t.path()).unwrap(),
            commit: "c".repeat(40),
            retired: false,
            reserved_at_ms: Some(1),
            retired_at_ms: None,
        };
        let id = s.named_save(BRANCHES, &lease.key, &op, None).unwrap();
        assert!(
            operation_retire(
                &s,
                "demo",
                "main",
                &id,
                &format!("RETIRE UPGRADE {}", &id[..12])
            )
            .is_err()
        );
        drop(lease);
        assert!(operation_retire(&s, "demo", "main", &id, "WRONG").is_err());
        assert!(
            operation_retire(
                &s,
                "demo",
                "other",
                &id,
                &format!("RETIRE UPGRADE {}", &id[..12])
            )
            .is_err()
        );
        let status = operation_status(&s, "demo", "main").unwrap();
        assert_eq!(status["canRetire"], true);
        assert_eq!(status["canStart"], false);
        let result = operation_retire(
            &s,
            "demo",
            "main",
            &id,
            &format!("RETIRE UPGRADE {}", &id[..12]),
        )
        .unwrap();
        assert_eq!(result["status"], "retired");
        assert!(
            operation_retire(
                &s,
                "demo",
                "main",
                &id,
                &format!("RETIRE UPGRADE {}", &id[..12])
            )
            .is_err()
        );
        let lease = BranchLease::acquire(&s, "demo", "main").unwrap();
        assert!(lease.ensure_start(&s, &op.scan_id).is_err());
        assert!(lease.ensure_start(&s, &"e".repeat(64)).is_err());
        assert!(lease.require_intent(&s, &op.intent_id).is_err());
    }

    #[test]
    fn current_unstarted_draft_resume_and_abandon_are_explicit_and_single_use() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let now = approval::now_ms().unwrap();
        let repo = t.path().join("synthetic-no-execution");
        std::fs::create_dir(&repo).unwrap();
        let repo = dunce::canonicalize(&repo).unwrap();
        let profile = project::Profile {
            id: "demo".into(),
            name: "Demo".into(),
            repo: repo.clone(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: false,
            allowed_scopes: vec![],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: Default::default(),
            created_at_ms: now,
            updated_at_ms: now,
            registration_nonce: None,
        };
        let digest = store
            .named_save("projects", "demo", &profile, None)
            .unwrap();
        let binding = project::Binding {
            id: "demo".into(),
            digest,
        };
        assert_eq!(
            operation_status(&store, "demo", "main").unwrap()["canStart"],
            true
        );
        // Test-only signed artifact. No resolver, runtime or Git operation.
        let plan:intent::Intent=serde_json::from_value(json!({
            "schema":1,"scanId":"a".repeat(64),"target":crate::upgrade::Target::for_adapter(Adapter::PnpmV9),
            "scope":{"repo":repo.clone(),"branch":"main","ref":"refs/heads/main","commit":"c".repeat(40),
                "checkedOut":"main","dirty":false,"upstreamRemote":null},
            "project":binding,"source":{"manifest":"d".repeat(64),"lock":"e".repeat(64)},
            "registry":"public","changes":[],"publicVersions":[],"createdAtMs":now,"expiresAtMs":now+30*60*1000
        })).unwrap();
        let intent_id = Store::prospective_id(state::UPGRADE_INTENTS, &plan).unwrap();
        let op = BranchOperation {
            project: binding,
            branch: "main".into(),
            scan_id: plan.scan_id.clone(),
            intent_id: intent_id.clone(),
            repo,
            commit: plan.scope.commit.clone(),
            retired: false,
            reserved_at_ms: Some(now),
            retired_at_ms: None,
        };
        let lease = BranchLease::acquire(&store, "demo", "main").unwrap();
        let marker = store.named_save(BRANCHES, &lease.key, &op, None).unwrap();
        assert_eq!(store.put(state::UPGRADE_INTENTS, &plan).unwrap(), intent_id);
        drop(lease);
        let v = operation_status(&store, "demo", "main").unwrap();
        assert_eq!(v["status"], "active");
        assert_eq!(v["intentStatus"], "not_started");
        assert_eq!(v["canStart"], false);
        assert_eq!(v["canRetire"], true);
        assert_eq!(v["operationId"], marker);
        assert_eq!(v["intentId"], intent_id);
        // An issued but unconsumed resolver receipt remains active until expiry.
        let receipt: intent::PrepareReceipt = serde_json::from_value(json!({
            "schema":1,"intentId":intent_id,"project":op.project,"issuedAtMs":now,
            "expiresAtMs":now+30*60*1000,"trustedChecks":false,"nonce":"f".repeat(32)
        }))
        .unwrap();
        let rid = store
            .put(state::UPGRADE_PREPARE_RECEIPTS, &receipt)
            .unwrap();
        store
            .named_save(
                INTENTS,
                &intent_id,
                &IntentState {
                    project: op.project.clone(),
                    branch: "main".into(),
                    status: "preparing".into(),
                    candidate_id: None,
                    note: None,
                },
                None,
            )
            .unwrap();
        let phase = operation_status(&store, "demo", "main").unwrap();
        assert_eq!(phase["status"], "retirement_required");
        assert_eq!(phase["canRetire"], false);
        let confirm = format!("RETIRE UPGRADE {}", &marker[..12]);
        assert!(operation_retire(&store, "demo", "main", &marker, &confirm).is_err());
        // Consumed preparation (not application), terminated before creating
        // a candidate. No application receipt/journal and no active lease.
        store.consume_upgrade_prepare(&rid).unwrap();
        let phase = operation_status(&store, "demo", "main").unwrap();
        assert_eq!(phase["canRetire"], true);
        assert_eq!(
            operation_retire(&store, "demo", "main", &marker, &confirm).unwrap()["status"],
            "retired"
        );
        let lease = BranchLease::acquire(&store, "demo", "main").unwrap();
        assert!(lease.require_intent(&store, &intent_id).is_err());
        assert!(lease.ensure_start(&store, &op.scan_id).is_err());
        let retired = pointer(&store, "demo", "main")
            .unwrap()
            .unwrap()
            .1
            .retired_at_ms
            .unwrap();
        let signed_scan = |created_at_ms: u64| {
            let report = scan::Report {
                mode: "committed".into(),
                registry: "public".into(),
                allowed_scopes: vec![],
                project: Some(op.project.clone()),
                scope: plan.scope.clone(),
                framework: "Node.js".into(),
                ecosystem: "pnpm".into(),
                source_digests: plan.source.clone(),
                warnings: vec![],
                rows: vec![],
                summary: scan::Counts {
                    total: 0,
                    updates: 0,
                    actionable: 0,
                    unchecked: 0,
                },
                root_node: true,
                root_coverage_incomplete: false,
                composer_reports: vec![],
                nuget_reports: vec![],
                nested_npm_reports: vec![],
                coverage_warnings: vec![],
            };
            store
                .put(
                    state::SCANS,
                    &approval::StoredScan {
                        created_at_ms,
                        report,
                        local_npm_preview_scan: false,
                    },
                )
                .unwrap()
        };
        let older = signed_scan(retired.saturating_sub(1));
        let equal = signed_scan(retired);
        let fresh = signed_scan(retired + 1);
        assert_ne!(older, op.scan_id);
        assert!(lease.ensure_start_at(&store, &older, retired + 2).is_err());
        assert!(lease.ensure_start_at(&store, &equal, retired + 2).is_err());
        assert!(lease.ensure_start_at(&store, &fresh, retired).is_err()); // future report
        assert!(
            lease
                .ensure_start_at(&store, &fresh, retired.saturating_sub(1))
                .is_err()
        ); // clock rollback
        assert!(lease.ensure_start_at(&store, &fresh, retired + 2).is_ok());
    }

    #[test]
    fn orphan_journal_and_other_worktree_writer_prevent_retirement() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let repo = t.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        let repo = dunce::canonicalize(&repo).unwrap();
        let guard = BranchLease::acquire(&store, "demo", "main").unwrap();
        let op = BranchOperation {
            project: project::Binding {
                id: "demo".into(),
                digest: "d".repeat(64),
            },
            branch: "main".into(),
            scan_id: "a".repeat(64),
            intent_id: "b".repeat(64),
            repo: repo.clone(),
            commit: "c".repeat(40),
            retired: false,
            reserved_at_ms: Some(1),
            retired_at_ms: None,
        };
        let marker = store.named_save(BRANCHES, &guard.key, &op, None).unwrap();
        drop(guard);
        let confirmation = format!("RETIRE UPGRADE {}", &marker[..12]);
        let competing = crate::transaction::lock_worktree(&store, &repo).unwrap();
        assert_eq!(
            operation_status(&store, "demo", "main").unwrap()["canRetire"],
            false
        );
        assert!(operation_retire(&store, "demo", "main", &marker, &confirmation).is_err());
        drop(competing);
        // Create orphan journal with no receipt/marker, no actual worktree write.
        let (token, _) = store.create_run_directory().unwrap();
        store.journal_dir(&token, true).unwrap();
        assert_eq!(
            operation_status(&store, "demo", "main").unwrap()["canRetire"],
            false
        );
        assert!(operation_retire(&store, "demo", "main", &marker, &confirmation).is_err());
        assert!(!pointer(&store, "demo", "main").unwrap().unwrap().1.retired);
    }
}
