//! Independent local-only project scan schedule. No remote repository scheduler.
use crate::{
    Result, approval,
    project::{self, Binding},
    registry::PublicRegistry,
    repository,
    scan::LookupResult,
    state::Store,
};
use serde::{Deserialize, Serialize};

const HOUR: u64 = 3_600_000;
const MINUTE: u64 = 60_000;
pub fn interval(hours: u16) -> Result<u16> {
    if [1, 3, 6, 12, 24, 168].contains(&hours) {
        Ok(hours)
    } else {
        Err("Choose 1, 3, 6, 12, 24 or 168 hours".into())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schedule {
    pub project: Binding,
    pub branch: String,
    pub enabled: bool,
    pub interval_hours: u16,
    pub next_due: u64,
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub last_scan_id: Option<String>,
    pub failures: u8,
    pub last_status: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tick {
    pub project: String,
    pub status: String,
    pub next_due: Option<u64>,
    pub scan_id: Option<String>,
}
pub fn get(store: &Store, id: &str) -> Result<Option<(String, Schedule)>> {
    let state = store.named_get::<Schedule>("schedulers", id)?;
    if let Some((_, s)) = &state {
        interval(s.interval_hours)?;
        if s.project.id != id
            || s.failures > 30
            || !matches!(
                s.last_status.as_str(),
                "configured" | "completed" | "deferred" | "incomplete" | "failed"
            )
        {
            return Err("Invalid schedule state".into());
        }
    }
    Ok(state)
}
#[derive(Clone, Debug)]
pub struct Configure<'a> {
    pub enabled: bool,
    pub branch: Option<&'a str>,
    pub interval_hours: u16,
    pub expected_project_digest: Option<&'a str>,
    pub confirmation: &'a str,
}
pub fn configure(store: &Store, id: &str, options: Configure<'_>) -> Result<Schedule> {
    configure_at(store, id, options, approval::now_ms()?)
}
fn configure_at(store: &Store, id: &str, options: Configure<'_>, at: u64) -> Result<Schedule> {
    if options.confirmation != format!("SAVE SCHEDULE {id}") {
        return Err("Schedule confirmation mismatch".into());
    }
    let _lease = store.operation_lease("schedulers", id)?;
    let (binding, p, branch) = project::select(store, id, options.branch)?;
    if options
        .expected_project_digest
        .is_some_and(|x| x != binding.digest)
    {
        return Err("Project changed during schedule setup".into());
    }
    if options.enabled && !p.public_npm {
        return Err("Authorize public npm in the project first".into());
    }
    let interval = interval(options.interval_hours)?;
    let previous = get(store, id)?;
    let same = previous
        .as_ref()
        .is_some_and(|(_, s)| s.project == binding && s.branch == branch);
    let state = Schedule {
        project: binding,
        branch,
        enabled: options.enabled,
        interval_hours: interval,
        next_due: at,
        last_attempt: if same {
            previous.as_ref().and_then(|(_, s)| s.last_attempt)
        } else {
            None
        },
        last_success: if same {
            previous.as_ref().and_then(|(_, s)| s.last_success)
        } else {
            None
        },
        last_scan_id: if same {
            previous.as_ref().and_then(|(_, s)| s.last_scan_id.clone())
        } else {
            None
        },
        failures: 0,
        last_status: "configured".into(),
    };
    store.named_save(
        "schedulers",
        id,
        &state,
        previous.as_ref().map(|(d, _)| d.as_str()),
    )?;
    Ok(state)
}
fn result(id: &str, status: &str, next_due: Option<u64>, scan_id: Option<String>) -> Tick {
    Tick {
        project: id.into(),
        status: status.into(),
        next_due,
        scan_id,
    }
}
fn run_at(
    store: &Store,
    id: &str,
    manual: bool,
    clock: &dyn Fn() -> Result<u64>,
    fetch: &dyn Fn(&str) -> LookupResult,
) -> Result<Tick> {
    let _lease = match store.operation_lease("schedulers", id) {
        Ok(x) => x,
        Err(_) => return Ok(result(id, "busy", None, None)),
    };
    let Some((digest, state)) = get(store, id)? else {
        return Ok(result(id, "disabled", None, None));
    };
    if !state.enabled {
        return Ok(result(id, "disabled", None, None));
    }
    let (binding, p) = project::get(store, id)?;
    if state.project != binding || !p.public_npm || !p.branches.contains(&state.branch) {
        return Ok(result(id, "configuration_changed", None, None));
    }
    let at = clock()?;
    if !manual && at < state.next_due {
        return Ok(result(id, "not_due", Some(state.next_due), None));
    }
    let mut pending = state.clone();
    pending.last_attempt = Some(at);
    pending.next_due = at.saturating_add(15 * MINUTE);
    pending.last_status = "deferred".into();
    let digest = store.named_save("schedulers", id, &pending, Some(&digest))?;
    let source = if manual { "manual" } else { "scheduled" };
    let defer = |status: &str, report: Option<(&str, &approval::StoredScan)>| -> Result<Tick> {
        let mut s = pending.clone();
        s.failures = s.failures.saturating_add(1).min(30);
        s.last_status = status.into();
        s.next_due = clock()?.saturating_add(
            (15 * MINUTE * (1u64 << s.failures.saturating_sub(1).min(5))).min(6 * HOUR),
        );
        store.named_save("schedulers", id, &s, Some(&digest))?;
        let reason = match status {
            "incomplete" => "Some packages could not be checked",
            "deferred" => "Selected snapshot was dirty, stale or not eligible",
            _ => "Scheduled check or local report processing failed",
        };
        crate::history::record(
            store,
            &binding,
            &p.repo,
            &state.branch,
            crate::history::Attempt {
                source,
                status,
                started: at,
                finished: clock()?,
                report,
                reason: Some(reason),
            },
        )?;
        Ok(result(id, status, Some(s.next_due), None))
    };
    let scope = match repository::scope(&p.repo, &state.branch) {
        Ok(s) => s,
        Err(_) => return defer("failed", None),
    };
    if !repository::notification_fresh(&scope) {
        return defer("deferred", None);
    }
    let (scan_id, report) = match project::scan_with_raw(store, id, Some(&state.branch), fetch) {
        Ok(v) => v,
        Err(_) => return defer("failed", None),
    };
    let r = &report.report;
    if r.project.as_ref() != Some(&binding)
        || r.scope.repo != scope.repo
        || r.scope.branch != scope.branch
        || r.scope.commit != scope.commit
        || r.registry != "public-npm"
        || r.mode != "committed"
        || !repository::notification_fresh(&r.scope)
        || project::verify_binding(
            store,
            r.project.as_ref(),
            &r.scope.repo,
            &r.scope.branch,
            &r.registry,
            &r.allowed_scopes,
        )
        .is_err()
    {
        return defer("deferred", Some((&scan_id, &report)));
    }
    if !r.root_complete() {
        return defer("incomplete", Some((&scan_id, &report)));
    }
    let queued = match crate::outbox::observe_scan(store, &scan_id) {
        Ok(v) => v,
        Err(_) => return defer("failed", Some((&scan_id, &report))),
    };
    if queued.status == "skipped"
        && queued.reason.as_deref() != Some("update notifications disabled")
    {
        return defer("deferred", Some((&scan_id, &report)));
    }
    let finished = clock()?;
    let mut success = pending;
    success.last_success = Some(finished);
    success.last_scan_id = Some(scan_id.clone());
    success.failures = 0;
    success.last_status = "completed".into();
    success.next_due = finished.saturating_add(u64::from(success.interval_hours) * HOUR);
    store.named_save("schedulers", id, &success, Some(&digest))?;
    crate::history::record(
        store,
        &binding,
        &p.repo,
        &state.branch,
        crate::history::Attempt {
            source,
            status: if r.complete() {
                "completed"
            } else {
                "incomplete"
            },
            started: at,
            finished,
            report: Some((&scan_id, &report)),
            reason: if r.complete() {
                None
            } else {
                Some("Root npm check completed; additional reports may require a manual check")
            },
        },
    )?;
    Ok(result(
        id,
        "completed",
        Some(success.next_due),
        Some(scan_id),
    ))
}
pub fn run(store: &Store, id: &str, manual: bool) -> Result<Tick> {
    let registry = PublicRegistry::default();
    run_at(store, id, manual, &approval::now_ms, &|name| {
        registry.fetch(name)
    })
}
pub fn tick(store: &Store) -> Result<Vec<Tick>> {
    Ok(project::list(store)?
        .into_iter()
        .map(|(b, _)| {
            run(store, &b.id, false).unwrap_or_else(|_| result(&b.id, "failed", None, None))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{project::Input, scan::Metadata};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::{cell::Cell, fs, path::Path};
    fn git(repo: &Path, args: &[&str]) {
        repository::git(repo, args).unwrap();
    }
    #[test]
    fn interval_catchup_busy_dirty_and_incomplete() {
        for h in [1, 3, 6, 12, 24, 168] {
            assert_eq!(interval(h).unwrap(), h);
        }
        assert!(interval(2).is_err());
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"is-number":"6.0.0"}});
        let lock = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([0u8;64]))}}});
        fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        git(&repo, &["branch", "feature"]);
        let store = Store::new(&root.join("state")).unwrap();
        let input = Input {
            id: "sample".into(),
            name: "Sample".into(),
            repo: repo.clone(),
            default_branch: "feature".into(),
            branches: vec!["feature".into()],
            public_npm: true,
            allowed_scopes: vec![],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: None,
        };
        project::save(&store, input.clone(), false, "REGISTER PROJECT sample").unwrap();
        let at = Cell::new(1_000_000u64);
        let clock = || Ok(at.get());
        let calls = Cell::new(0);
        let fetch = |_: &str| {
            calls.set(calls.get() + 1);
            Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        configure_at(
            &store,
            "sample",
            Configure {
                enabled: false,
                branch: None,
                interval_hours: 24,
                expected_project_digest: None,
                confirmation: "SAVE SCHEDULE sample",
            },
            at.get(),
        )
        .unwrap();
        assert_eq!(
            run_at(&store, "sample", false, &clock, &fetch)
                .unwrap()
                .status,
            "disabled"
        );
        configure_at(
            &store,
            "sample",
            Configure {
                enabled: true,
                branch: None,
                interval_hours: 1,
                expected_project_digest: None,
                confirmation: "SAVE SCHEDULE sample",
            },
            at.get(),
        )
        .unwrap();
        let first = run_at(&store, "sample", false, &clock, &fetch).unwrap();
        assert_eq!(first.status, "completed");
        assert_eq!(first.next_due, Some(at.get() + HOUR));
        assert_eq!(calls.get(), 1);
        assert_eq!(
            run_at(&store, "sample", false, &clock, &fetch)
                .unwrap()
                .status,
            "not_due"
        );
        assert_eq!(calls.get(), 1);
        let lease = store.operation_lease("schedulers", "sample").unwrap();
        assert_eq!(
            run_at(&store, "sample", true, &clock, &fetch)
                .unwrap()
                .status,
            "busy"
        );
        drop(lease);
        let worktree = root.join("feature");
        git(
            &repo,
            &["worktree", "add", worktree.to_str().unwrap(), "feature"],
        );
        fs::write(worktree.join("dirty"), "local edit").unwrap();
        at.set(first.next_due.unwrap() + HOUR * 5);
        let deferred = run_at(&store, "sample", false, &clock, &fetch).unwrap();
        assert_eq!(deferred.status, "deferred");
        assert_eq!(calls.get(), 1);
        fs::remove_file(worktree.join("dirty")).unwrap();
        at.set(deferred.next_due.unwrap());
        let incomplete = |_: &str| {
            Ok(Metadata {
                versions: vec!["7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        assert_eq!(
            run_at(&store, "sample", true, &clock, &incomplete)
                .unwrap()
                .status,
            "incomplete"
        );
        assert_eq!(
            get(&store, "sample").unwrap().unwrap().1.last_scan_id,
            first.scan_id
        );
        let logs = crate::history::entries(&store, "sample", "feature").unwrap();
        assert_eq!(logs.len(), 3); // no idle/busy/disabled records
        assert_eq!(logs[0].status, "incomplete");
        assert_eq!(logs[0].source, "manual");
        assert_eq!(logs[0].metrics.as_ref().unwrap().unchecked, 1);
        assert_eq!(logs[1].status, "deferred");
        assert!(logs[1].metrics.is_none());
        assert_eq!(logs[2].status, "completed");
        assert_eq!(logs[2].source, "scheduled");
        assert_eq!(logs[2].scan_id, first.scan_id);
        let mut changed = input;
        changed.public_npm = false;
        project::save(&store, changed, true, "REPLACE PROJECT sample").unwrap();
        assert_eq!(
            run_at(&store, "sample", true, &clock, &fetch)
                .unwrap()
                .status,
            "configuration_changed"
        );
    }
}
