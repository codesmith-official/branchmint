//! Exact project/branch/version ignore windows. Never change package files.
use crate::{
    Result,
    approval::{self, StoredScan},
    project,
    scan::{self, Report, Row},
    state::{SCANS, Store},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
const DAY: u64 = 86_400_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    row_id: String,
    fingerprint: String,
    expires_at: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IgnoreState {
    project_id: String,
    project_digest: String,
    branch: String,
    entries: Vec<Entry>,
}
pub fn fingerprint(row: &Row) -> Result<String> {
    if row.status != "update_available"
        || row.name.is_none()
        || row.locked.is_none()
        || row.recommended.is_none()
    {
        return Err("Choose an available update".into());
    }
    Ok(scan::hash(&serde_json::to_vec(
        &serde_json::json!({"name":row.name,"category":row.category,"from":row.locked,"to":row.recommended,"latest":row.latest,"wanted":row.wanted}),
    )?))
}
fn state_key(r: &Report) -> Result<String> {
    let b = r.project.as_ref().ok_or("Use a registered project scan")?;
    Ok(scan::hash(&serde_json::to_vec(
        &serde_json::json!({"projectId":b.id,"branch":r.scope.branch,"projectDigest":b.digest}),
    )?))
}
fn read(store: &Store, r: &Report) -> Result<Option<(String, IgnoreState)>> {
    let b = r.project.as_ref().ok_or("Use a registered project scan")?;
    project::verify_binding(
        store,
        Some(b),
        &r.scope.repo,
        &r.scope.branch,
        &r.registry,
        &r.allowed_scopes,
    )?;
    let value = store.named_get::<IgnoreState>("ignores", &state_key(r)?)?;
    if let Some((_, v)) = &value
        && (v.project_id != b.id
            || v.project_digest != b.digest
            || v.branch != r.scope.branch
            || v.entries.len() > 500)
    {
        return Err("Ignore configuration identity invalid".into());
    }
    Ok(value)
}
pub fn list_at(store: &Store, r: &Report, at: u64) -> Result<Vec<String>> {
    if r.project.is_none() || !r.root_node || !matches!(r.ecosystem.as_str(), "npm" | "pnpm") {
        return Ok(vec![]);
    }
    let Some((_, v)) = read(store, r)? else {
        return Ok(vec![]);
    };
    let active = v
        .entries
        .iter()
        .filter(|e| e.expires_at > at)
        .map(|e| e.fingerprint.as_str())
        .collect::<BTreeSet<_>>();
    Ok(r.rows
        .iter()
        .filter(|r| fingerprint(r).is_ok_and(|k| active.contains(k.as_str())))
        .map(|r| r.id.clone())
        .collect())
}
pub fn change_at(
    store: &Store,
    scan_id: &str,
    row_id: &str,
    days: u8,
    undo: bool,
    at: u64,
) -> Result<Vec<String>> {
    let stored: StoredScan = store.get(SCANS, scan_id)?;
    let r = &stored.report;
    if !r.root_node || !matches!(r.ecosystem.as_str(), "npm" | "pnpm") {
        return Err(
            "This dependency manager is report-only; ignore actions are unavailable".into(),
        );
    }
    if r.mode != "committed" || ![1, 7, 30].contains(&days) {
        return Err("Invalid ignore option".into());
    }
    let key = state_key(r)?;
    let _lease = store.operation_lease("ignores", &key)?;
    let row = r
        .rows
        .iter()
        .find(|row| row.id == row_id)
        .ok_or("Unknown scan row")?;
    let fp = fingerprint(row)?;
    let previous = read(store, r)?;
    let b = r.project.as_ref().ok_or("Registered project required")?;
    let mut state = IgnoreState {
        project_id: b.id.clone(),
        project_digest: b.digest.clone(),
        branch: r.scope.branch.clone(),
        entries: previous
            .as_ref()
            .map(|(_, e)| e.entries.clone())
            .unwrap_or_default(),
    };
    state
        .entries
        .retain(|e| e.expires_at > at && e.fingerprint != fp && e.row_id != row_id);
    if !undo {
        state.entries.push(Entry {
            row_id: row_id.into(),
            fingerprint: fp,
            expires_at: at.saturating_add(u64::from(days) * DAY),
        });
    }
    if state.entries.len() > 500 {
        return Err("Ignore list exceeds limit".into());
    }
    store.named_save(
        "ignores",
        &key,
        &state,
        previous.as_ref().map(|(id, _)| id.as_str()),
    )?;
    list_at(store, r, at)
}
pub fn change(
    store: &Store,
    scan_id: &str,
    row_id: &str,
    days: u8,
    undo: bool,
) -> Result<Vec<String>> {
    change_at(store, scan_id, row_id, days, undo, approval::now_ms()?)
}
