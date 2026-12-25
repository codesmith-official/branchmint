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
    let stored = StoredScan {
        created_at_ms: now_ms()?,
        report,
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
    if !r.root_node || r.ecosystem != "npm" || !r.root_complete() {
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
    let expected = draft(&plan.scan_id, &stored, &selections, plan.created_at_ms)?;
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
    scan::verify_plan_snapshot(&plan.scope, &plan.source_digests, &plan.changes)
}
pub fn approve(store: &Store, plan_id: &str, confirmation: &str) -> Result<(String, Receipt)> {
    let p: Plan = store.get(PLANS, plan_id)?;
    check_fresh(store, &p)?;
    if confirmation != format!("APPROVE {}", &plan_id[..12]) {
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
    Ok(p)
}
