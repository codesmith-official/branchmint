//! Signed, bounded, local check history. Historical reports are read-only and
//! retain exact project/repository/branch identity even after profile edits.
use crate::{
    Result,
    approval::StoredScan,
    project::{self, Binding},
    scan,
    state::{self, Store},
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

const LIMIT: usize = 200;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metrics {
    pub total: usize,
    pub updates: usize,
    pub actionable: usize,
    pub unchecked: usize,
    pub patch: usize,
    pub minor: usize,
    pub major: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub project_digest: String,
    pub source: String,
    pub status: String,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
    pub scan_id: Option<String>,
    pub commit: Option<String>,
    pub metrics: Option<Metrics>,
    pub reason: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct History {
    project_id: String,
    repo: PathBuf,
    branch: String,
    entries: Vec<Entry>,
}
#[derive(Clone, Debug)]
pub struct Attempt<'a> {
    pub source: &'a str,
    pub status: &'a str,
    pub started: u64,
    pub finished: u64,
    pub report: Option<(&'a str, &'a StoredScan)>,
    pub reason: Option<&'a str>,
}
fn key(id: &str, repo: &Path, branch: &str) -> Result<String> {
    Ok(scan::hash(&serde_json::to_vec(&(id, repo, branch))?))
}
fn valid_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn validate(h: &History, id: &str, repo: &Path, branch: &str) -> Result<()> {
    if h.project_id != id || h.repo != repo || h.branch != branch || h.entries.len() > LIMIT {
        return Err("Scan history identity mismatch".into());
    }
    for e in &h.entries {
        if !valid_hex(&e.id, 32)
            || !valid_hex(&e.project_digest, 64)
            || !matches!(
                e.source.as_str(),
                "manual" | "scheduled" | "chat" | "working-tree"
            )
            || !matches!(
                e.status.as_str(),
                "completed" | "incomplete" | "failed" | "deferred"
            )
            || e.finished_at_ms < e.started_at_ms
            || e.scan_id.as_ref().is_some_and(|s| !valid_hex(s, 64))
            || e.scan_id.is_some() != e.metrics.is_some()
            || e.scan_id.is_some() != e.commit.is_some()
            || e.commit
                .as_ref()
                .is_some_and(|c| !valid_hex(c, 40) && !valid_hex(c, 64))
            || e.reason.as_ref().is_some_and(|r| r.len() > 200)
            || e.metrics.as_ref().is_some_and(|m| {
                m.actionable > m.total
                    || m.updates > m.total
                    || m.unchecked > m.total
                    || m.patch.saturating_add(m.minor).saturating_add(m.major) > m.total
            })
        {
            return Err("Invalid scan history entry".into());
        }
    }
    Ok(())
}
pub fn record(
    store: &Store,
    binding: &Binding,
    repo: &Path,
    branch: &str,
    a: Attempt<'_>,
) -> Result<()> {
    let name = key(&binding.id, repo, branch)?;
    // Independent scans may finish at once; serialize this small local append.
    let mut lease = None;
    for _ in 0..8 {
        if let Ok(f) = store.operation_lease("history", &name) {
            lease = Some(f);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _lease = lease.ok_or("Check history is busy; retry later")?;
    let old = store.named_get::<History>("history", &name)?;
    let mut log = old.as_ref().map(|(_, h)| h.clone()).unwrap_or(History {
        project_id: binding.id.clone(),
        repo: repo.to_path_buf(),
        branch: branch.into(),
        entries: vec![],
    });
    validate(&log, &binding.id, repo, branch)?;
    let (scan_id, commit, metrics) = if let Some((id, s)) = a.report {
        let r = &s.report;
        if r.project.as_ref() != Some(binding) || r.scope.repo != repo || r.scope.branch != branch {
            return Err("Scan history report does not match its project and branch".into());
        }
        let count = |kind: &str| {
            r.rows
                .iter()
                .filter(|p| p.update_type.as_deref() == Some(kind))
                .count()
                + r.composer_reports
                    .iter()
                    .chain(r.nuget_reports.iter())
                    .map(|g| {
                        g.rows
                            .iter()
                            .filter(|p| p.update_type.as_deref() == Some(kind))
                            .count()
                    })
                    .sum::<usize>()
                + r.nested_npm_reports
                    .iter()
                    .map(|g| {
                        g.rows
                            .iter()
                            .filter(|p| p.update_type.as_deref() == Some(kind))
                            .count()
                    })
                    .sum::<usize>()
        };
        let totals = r.aggregate_counts();
        (
            Some(id.to_owned()),
            Some(r.scope.commit.clone()),
            Some(Metrics {
                total: totals.total,
                updates: totals.updates,
                actionable: totals.actionable,
                unchecked: totals.unchecked,
                patch: count("patch"),
                minor: count("minor"),
                major: count("major"),
            }),
        )
    } else {
        (None, None, None)
    };
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "Could not create check history ID")?;
    let id = bytes.iter().map(|b| format!("{b:02x}")).collect();
    log.entries.push(Entry {
        id,
        project_digest: binding.digest.clone(),
        source: a.source.into(),
        status: a.status.into(),
        started_at_ms: a.started,
        finished_at_ms: a.finished.max(a.started),
        scan_id,
        commit,
        metrics,
        reason: a.reason.map(str::to_owned),
    });
    log.entries.sort_by_key(|e| e.finished_at_ms);
    if log.entries.len() > LIMIT {
        log.entries.drain(..log.entries.len() - LIMIT);
    }
    validate(&log, &binding.id, repo, branch)?;
    store.named_save(
        "history",
        &name,
        &log,
        old.as_ref().map(|(d, _)| d.as_str()),
    )?;
    Ok(())
}
pub fn entries(store: &Store, id: &str, branch: &str) -> Result<Vec<Entry>> {
    let (_, profile, selected) = project::select(store, id, Some(branch))?;
    let name = key(id, &profile.repo, &selected)?;
    let Some((_, h)) = store.named_get::<History>("history", &name)? else {
        return Ok(vec![]);
    };
    validate(&h, id, &profile.repo, &selected)?;
    Ok(h.entries.into_iter().rev().collect())
}
pub fn detail(
    store: &Store,
    id: &str,
    branch: &str,
    attempt_id: &str,
) -> Result<(Entry, StoredScan)> {
    let e = entries(store, id, branch)?
        .into_iter()
        .find(|e| e.id == attempt_id)
        .ok_or("Check history entry not found")?;
    let scan_id = e
        .scan_id
        .as_deref()
        .ok_or("This attempt has no package report")?;
    let s: StoredScan = store.get(state::SCANS, scan_id)?;
    let (_, profile, _) = project::select(store, id, Some(branch))?;
    let r = &s.report;
    if r.project
        .as_ref()
        .is_none_or(|b| b.id != id || b.digest != e.project_digest)
        || r.scope.repo != profile.repo
        || r.scope.branch != branch
        || e.commit.as_ref() != Some(&r.scope.commit)
    {
        return Err("Historical report identity mismatch".into());
    }
    Ok((e, s))
}
