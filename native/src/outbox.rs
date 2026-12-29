//! Signed local notification events, exact recipient hashes, and deduplication.
//! The outbox never sends messages.
use crate::{
    Result,
    approval::{self, Plan, StoredScan},
    ignore,
    notification_settings::{Recipient, Settings},
    project::{self, Binding, Profile},
    repository,
    resolution::PreparedRun,
    scan::{self, Row},
    state::{PLANS, RUNS, SCANS, Store},
};
use jiff::{Timestamp, ToSpan, tz::TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn digest<T: Serialize>(v: &T) -> Result<String> {
    Ok(scan::hash(&serde_json::to_vec(v)?))
}
pub fn recipient_key(r: &Recipient) -> Result<String> {
    digest(&(
        r.channel.as_str(),
        r.destination.as_str(),
        r.role.as_str(),
        r.connection_ref.as_deref(),
    ))
}
pub fn bucket(at: u64, frequency: &str, event_id: &str) -> Result<String> {
    if frequency == "on_change" {
        return Ok(event_id.into());
    }
    let time =
        Timestamp::from_millisecond(i64::try_from(at)?)?.to_zoned_datetime(TimeZone::system());
    let mut day = time.date();
    if frequency == "weekly_digest" {
        day = day.checked_sub(i64::from(day.weekday().to_monday_zero_offset()).days())?;
    } else if frequency != "daily_digest" {
        return Err("Invalid delivery frequency".into());
    }
    Ok(day.to_string())
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionRow {
    pub row_id: String,
    pub name: String,
    pub category: String,
    pub from: String,
    pub to: String,
    pub latest: Option<String>,
    pub wanted: Option<String>,
    pub actionable: bool,
}
impl VersionRow {
    fn from_row(row: &Row) -> Option<Self> {
        if row.status != "update_available" || row.registry_evidence != "public_npm" {
            return None;
        }
        Some(Self {
            row_id: row.id.clone(),
            name: row.name.clone()?,
            category: row.category.clone(),
            from: row.locked.clone()?,
            to: row.recommended.clone()?,
            latest: row.latest.clone(),
            wanted: row.wanted.clone(),
            actionable: row.actionable,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Delivery {
    pub recipient_id: String,
    pub channel: String,
    pub role: String,
    pub frequency: String,
    pub bucket: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub project: Binding,
    pub project_name: String,
    pub branch: String,
    pub commit: String,
    pub kind: String,
    pub observed_at_ms: u64,
    pub source_id: String,
    pub fingerprint: String,
    pub state: String,
    pub validation: Option<String>,
    pub rows: Vec<VersionRow>,
    pub total: usize,
    pub deliveries: Vec<Delivery>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Checkpoint {
    project: Binding,
    branch: String,
    fingerprint: String,
    transition_id: String,
    event_id: Option<String>,
    commit: String,
    scan_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Observe {
    pub status: String,
    pub reason: Option<String>,
    pub event_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    pub delivery: Delivery,
    pub events: Vec<Event>,
}
fn observe_result(s: &str, r: Option<&str>, id: Option<String>) -> Observe {
    Observe {
        status: s.into(),
        reason: r.map(str::to_owned),
        event_id: id,
    }
}
fn deliveries(settings: &Settings, at: u64, id: &str) -> Result<Vec<Delivery>> {
    settings
        .recipients
        .iter()
        .map(|r| {
            let frequency = if r.role == "manager" && settings.manager_digest != "none" {
                if settings.manager_digest == "daily" {
                    "daily_digest"
                } else {
                    "weekly_digest"
                }
            } else {
                settings.frequency.as_str()
            };
            Ok(Delivery {
                recipient_id: recipient_key(r)?,
                channel: r.channel.clone(),
                role: r.role.clone(),
                frequency: frequency.into(),
                bucket: bucket(at, frequency, id)?,
            })
        })
        .collect()
}
fn checkpoint_key(binding: &Binding, branch: &str) -> Result<String> {
    digest(&(binding, branch))
}
fn checkpoint(
    store: &Store,
    binding: &Binding,
    branch: &str,
) -> Result<Option<(String, Checkpoint)>> {
    let r = store.named_get::<Checkpoint>("checkpoints", &checkpoint_key(binding, branch)?)?;
    if r.as_ref()
        .is_some_and(|(_, c)| c.project != *binding || c.branch != branch)
    {
        return Err("Notification checkpoint identity mismatch".into());
    }
    Ok(r)
}
fn put_event(store: &Store, event: &Event) -> Result<bool> {
    if event.rows.len() > 100
        || event.total > 1000
        || event.total < event.rows.len()
        || event.deliveries.len() > 50
    {
        return Err("Invalid notification event".into());
    }
    if let Some((_, old)) = store.named_get::<Event>("outbox", &event.id)? {
        if old.id != event.id
            || old.project != event.project
            || old.branch != event.branch
            || old.fingerprint != event.fingerprint
            || old.kind != event.kind
        {
            return Err("Outbox deduplication collision".into());
        }
        return Ok(false);
    }
    store.named_save("outbox", &event.id, event, None)?;
    Ok(true)
}
pub fn get(store: &Store, id: &str) -> Result<Event> {
    let (_, event) = store
        .named_get::<Event>("outbox", id)?
        .ok_or("Outbox event not found")?;
    if event.id != id {
        return Err("Outbox identity mismatch".into());
    }
    Ok(event)
}
pub fn observe_scan(store: &Store, scan_id: &str) -> Result<Observe> {
    let stored: StoredScan = store.get(SCANS, scan_id)?;
    let r = &stored.report;
    let Some(binding) = &r.project else {
        return Ok(observe_result(
            "skipped",
            Some("unregistered project"),
            None,
        ));
    };
    project::verify_binding(
        store,
        Some(binding),
        &r.scope.repo,
        &r.scope.branch,
        &r.registry,
        &r.allowed_scopes,
    )?;
    let (_, profile) = project::get(store, &binding.id)?;
    let settings = &profile.notifications.settings;
    if !settings.enabled || !settings.events.updates {
        return Ok(observe_result(
            "skipped",
            Some("update notifications disabled"),
            None,
        ));
    }
    if r.mode != "committed" || r.registry != "public-npm" || !r.root_complete() {
        return Ok(observe_result(
            "skipped",
            Some("not a complete committed public scan"),
            None,
        ));
    }
    let key = checkpoint_key(binding, &r.scope.branch)?;
    let _lease = store.operation_lease("checkpoints", &key)?;
    let latest = project::latest_report(store, &binding.id, Some(&r.scope.branch))?;
    if latest
        .as_ref()
        .is_none_or(|l| l.scan_id != scan_id || l.stale || !l.stored.report.root_complete())
        || !repository::notification_fresh(&r.scope)
    {
        return Ok(observe_result(
            "skipped",
            Some("selected local snapshot changed or is dirty"),
            None,
        ));
    }
    let ignored = ignore::list_at(store, r, approval::now_ms()?)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut rows = r
        .rows
        .iter()
        .filter_map(VersionRow::from_row)
        .filter(|r| !ignored.contains(&r.row_id))
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| a.row_id.cmp(&b.row_id));
    let fingerprint = digest(&rows)?;
    let previous = checkpoint(store, binding, &r.scope.branch)?;
    let old_digest = previous.as_ref().map(|(d, _)| d.as_str());
    if let Some((_, old)) = &previous
        && old.fingerprint == fingerprint
    {
        let mut c = old.clone();
        c.commit = r.scope.commit.clone();
        c.scan_id = scan_id.into();
        store.named_save("checkpoints", &key, &c, old_digest)?;
        return Ok(observe_result(
            "unchanged",
            Some("availability unchanged"),
            None,
        ));
    }
    let transition = digest(&(
        &key,
        previous.as_ref().map(|(_, c)| c.transition_id.as_str()),
        &fingerprint,
    ))?;
    let event_id = if rows.is_empty() {
        None
    } else {
        Some(transition.clone())
    };
    let created = if let Some(id) = &event_id {
        let event = Event {
            id: id.clone(),
            project: binding.clone(),
            project_name: profile.name,
            branch: r.scope.branch.clone(),
            commit: r.scope.commit.clone(),
            kind: "updates".into(),
            observed_at_ms: stored.created_at_ms,
            source_id: scan_id.into(),
            fingerprint: fingerprint.clone(),
            state: "local_committed_snapshot".into(),
            validation: None,
            total: rows.len(),
            rows: rows.into_iter().take(100).collect(),
            deliveries: deliveries(settings, stored.created_at_ms, id)?,
        };
        put_event(store, &event)?
    } else {
        false
    };
    let cp = Checkpoint {
        project: binding.clone(),
        branch: r.scope.branch.clone(),
        fingerprint,
        transition_id: transition,
        event_id: event_id.clone(),
        commit: r.scope.commit.clone(),
        scan_id: scan_id.into(),
    };
    store.named_save("checkpoints", &key, &cp, old_digest)?;
    Ok(observe_result(
        if event_id.is_none() {
            "cleared"
        } else if created {
            "queued"
        } else {
            "already_queued"
        },
        None,
        event_id,
    ))
}
pub(crate) fn plan_rows(p: &Plan) -> Vec<VersionRow> {
    p.changes
        .iter()
        .map(|c| VersionRow {
            row_id: c.id.clone(),
            name: c.name.clone(),
            category: c.category.clone(),
            from: c.from.clone(),
            to: c.target.clone(),
            latest: None,
            wanted: None,
            actionable: true,
        })
        .collect()
}
fn run_event(
    store: &Store,
    p: &Plan,
    source_id: &str,
    kind: &str,
    at: u64,
    validation: &str,
) -> Result<Observe> {
    let Some(binding) = &p.project else {
        return Ok(observe_result(
            "skipped",
            Some("unregistered project"),
            None,
        ));
    };
    project::verify_binding(
        store,
        Some(binding),
        &p.scope.repo,
        &p.scope.branch,
        &p.registry,
        &p.allowed_scopes,
    )?;
    let (_, profile) = project::get(store, &binding.id)?;
    let settings = &profile.notifications.settings;
    if !settings.enabled
        || kind == "applied" && !settings.events.applied
        || kind == "failure" && !settings.events.failures
    {
        return Ok(observe_result(
            "skipped",
            Some("notifications disabled"),
            None,
        ));
    }
    let id = digest(&(binding, source_id, kind))?;
    let rows = plan_rows(p);
    let fingerprint = digest(&rows)?;
    let event = Event {
        id: id.clone(),
        project: binding.clone(),
        project_name: profile.name,
        branch: p.scope.branch.clone(),
        commit: p.scope.commit.clone(),
        kind: kind.into(),
        observed_at_ms: at,
        source_id: source_id.into(),
        fingerprint,
        state: if kind == "applied" {
            "local_applied_unpushed"
        } else {
            "local_validation_failed"
        }
        .into(),
        validation: Some(validation.into()),
        total: rows.len(),
        rows,
        deliveries: deliveries(settings, at, &id)?,
    };
    let created = put_event(store, &event)?;
    Ok(observe_result(
        if created { "queued" } else { "already_queued" },
        None,
        Some(id),
    ))
}
pub fn record_failure(store: &Store, run_id: &str) -> Result<Observe> {
    let run: PreparedRun = store.get(RUNS, run_id)?;
    if run.status == "prepared" {
        return Ok(observe_result("skipped", Some("no failure event"), None));
    }
    let p: Plan = store.get(PLANS, &run.plan_id)?;
    if p.local_npm.is_some() {
        return Ok(observe_result(
            "skipped",
            Some("local registry workflow is not an outbound event"),
            None,
        ));
    }
    approval::check_fresh(store, &p)?;
    run_event(
        store,
        &p,
        run_id,
        "failure",
        run.started_at_ms,
        &run.validation.state,
    )
}
pub fn record_applied(store: &Store, plan_id: &str, run_id: &str) -> Result<Observe> {
    let (p, run) = crate::resolution::verified_run(store, plan_id, run_id)?;
    if p.local_npm.is_some() {
        return Ok(observe_result(
            "skipped",
            Some("local registry workflow is not an outbound event"),
            None,
        ));
    }
    let at = crate::transaction::applied_evidence(store, &p, &run, run_id, None, &[])?;
    run_event(store, &p, run_id, "applied", at, &run.validation.state)
}
pub fn record_repair(store: &Store, repair_id: &str) -> Result<Observe> {
    let (candidate, p, run, _, _) = crate::compatibility::checked_result(store, repair_id)?;
    let paths = candidate
        .edits
        .iter()
        .map(|e| e.path.clone())
        .collect::<Vec<_>>();
    let at = crate::transaction::applied_evidence(
        store,
        &p,
        &run,
        &candidate.run_id,
        Some(repair_id),
        &paths,
    )?;
    run_event(store, &p, repair_id, "applied", at, "passed")
}
pub fn eligible_groups(store: &Store, id: &str) -> Result<(Profile, Vec<Group>, usize)> {
    let (binding, profile) = project::get(store, id)?;
    let names = store.named_list("outbox")?;
    if names.len() > 10_000 {
        return Err("Outbox preview limit exceeded".into());
    }
    let mut groups: BTreeMap<(String, String, String), Group> = BTreeMap::new();
    let mut skipped = 0;
    for name in names {
        let mut event = get(store, &name)?;
        if event.project.id != id {
            continue;
        }
        if event.project != binding || !profile.notifications.settings.enabled {
            skipped += 1;
            continue;
        }
        if event.kind == "updates" {
            let Some((_, cp)) = checkpoint(store, &binding, &event.branch)? else {
                skipped += 1;
                continue;
            };
            let latest = project::latest_report(store, id, Some(&event.branch))?;
            let Some(latest) = latest
                .filter(|l| !l.stale && l.stored.report.root_complete() && l.scan_id == cp.scan_id)
            else {
                skipped += 1;
                continue;
            };
            if cp.event_id.as_deref() != Some(event.id.as_str())
                || cp.fingerprint != event.fingerprint
            {
                skipped += 1;
                continue;
            }
            let ignored = ignore::list_at(store, &latest.stored.report, approval::now_ms()?)?
                .into_iter()
                .collect::<BTreeSet<_>>();
            if !ignored.is_empty() && event.total > event.rows.len() {
                skipped += 1;
                continue;
            }
            let before = event.rows.len();
            event.rows.retain(|r| !ignored.contains(&r.row_id));
            if event.rows.is_empty() {
                skipped += 1;
                continue;
            }
            event.total = event.total.saturating_sub(before - event.rows.len());
            event.commit = cp.commit;
            event.source_id = cp.scan_id;
        }
        for d in &event.deliveries {
            if !profile
                .notifications
                .settings
                .recipients
                .iter()
                .any(|r| recipient_key(r).is_ok_and(|key| key == d.recipient_id))
            {
                skipped += 1;
                continue;
            }
            let key = (
                d.recipient_id.clone(),
                d.frequency.clone(),
                d.bucket.clone(),
            );
            groups
                .entry(key)
                .or_insert_with(|| Group {
                    delivery: d.clone(),
                    events: vec![],
                })
                .events
                .push(event.clone());
        }
    }
    let mut groups = groups.into_values().collect::<Vec<_>>();
    for group in &mut groups {
        group.events.sort_by(|a, b| {
            a.observed_at_ms
                .cmp(&b.observed_at_ms)
                .then(a.id.cmp(&b.id))
        });
    }
    Ok((profile, groups, skipped))
}
fn plain(text: &str, limit: usize) -> String {
    let clean = text
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else if c == '<' {
                '‹'
            } else if c == '>' {
                '›'
            } else if c == '@' {
                '＠'
            } else {
                c
            }
        })
        .collect::<String>();
    if clean.chars().count() > limit {
        clean
            .chars()
            .take(limit.saturating_sub(20))
            .collect::<String>()
            + "\n[Preview truncated]"
    } else {
        clean
    }
}
pub fn render(channel: &str, subject: &str, text: &str) -> Result<Value> {
    let title = plain(subject, 150).replace(['\n', '\r', '\t'], " ");
    let body = plain(text, 3800);
    Ok(match channel {
        "email" => json!({"subject":title,"text":body}),
        "slack" => {
            json!({"text":body,"mrkdwn":false,"link_names":false,"unfurl_links":false,"unfurl_media":false})
        }
        "teams" => {
            json!({"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{"$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":title,"weight":"Bolder","wrap":true},{"type":"TextBlock","text":body,"wrap":true}]}}]})
        }
        "google_chat" | "mattermost" | "rocket_chat" | "webex" => json!({"text":body}),
        "discord" => json!({"content":plain(&body,1900),"allowed_mentions":{"parse":[]}}),
        "telegram" => json!({"text":body,"link_preview_options":{"is_disabled":true}}),
        "matrix" => json!({"msgtype":"m.text","body":body}),
        "custom_webhook" => {
            json!({"type":"branchmint.notification.preview","subject":title,"text":body})
        }
        _ => return Err("Unsupported notification channel".into()),
    })
}
pub fn payload(profile: &Profile, group: &Group, dry: bool) -> Result<Value> {
    let d = &group.delivery;
    let title = format!(
        "BranchMint: {} {}",
        profile.name,
        if d.frequency == "on_change" {
            "update".into()
        } else {
            format!("digest {}", d.bucket)
        }
    );
    let mut lines = vec![
        title.clone(),
        if dry {
            "Dry-run preview only. No message sent.".into()
        } else {
            "Local project report; remote state not verified.".into()
        },
    ];
    for e in &group.events {
        lines.push(format!(
            "\n{} @ {} | {} | {} packages | {}",
            e.branch,
            e.commit.chars().take(12).collect::<String>(),
            e.kind,
            e.total,
            match e.state.as_str() {
                "local_applied_unpushed" => "Applied locally; not pushed by BranchMint",
                "local_validation_failed" => "Local validation failed or preparation blocked",
                _ => "Local committed snapshot; remote status not checked",
            }
        ));
        if let Some(v) = &e.validation {
            lines.push(format!("Validation: {v}"));
        }
    }
    lines.push("Review and approve only in BranchMint.".into());
    for e in &group.events {
        lines.push(format!("\n{} package details:", e.branch));
        for r in e.rows.iter().take(if dry {
            if d.role == "manager" { 10 } else { 20 }
        } else {
            3
        }) {
            lines.push(format!(
                "{} {} → {}{}",
                r.name,
                r.from,
                r.to,
                if r.actionable { "" } else { " (report-only)" }
            ));
        }
        if e.total > e.rows.len() || !dry && e.total > 3 {
            lines.push("More packages in the local report.".into());
        }
    }
    render(&d.channel, &title, &lines.join("\n"))
}
pub fn preview(store: &Store, id: &str) -> Result<Value> {
    let (profile, groups, skipped) = eligible_groups(store, id)?;
    let previews=groups.into_iter().map(|g|{Ok(json!({"dryRun":true,"recipientId":g.delivery.recipient_id.chars().take(12).collect::<String>(),"channel":g.delivery.channel,"role":g.delivery.role,"frequency":g.delivery.frequency,"bucket":g.delivery.bucket,"eventIds":g.events.iter().map(|e|&e.id).collect::<Vec<_>>(),"payload":payload(&profile,&g,true)?}))}).collect::<Result<Vec<_>>>()?;
    Ok(json!({"project":id,"dryRun":true,"skipped":skipped,"previews":previews}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        notification_settings::{self, ProjectNotifications},
        project::Input,
        scan::Metadata,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::{fs, path::Path};
    fn git(repo: &Path, args: &[&str]) {
        repository::git(repo, args).unwrap();
    }
    #[test]
    fn outbox_deduplicates_and_suppresses_dirty_incomplete_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"is-number":"6.0.0"}});
        let l = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([0u8;64]))}}});
        fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_vec(&l).unwrap(),
        )
        .unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        let store = Store::new(&root.join("state")).unwrap();
        let settings = Settings {
            enabled: true,
            recipients: vec![Recipient {
                channel: "slack".into(),
                destination: "fixture-channel".into(),
                role: "developer".into(),
                connection_ref: None,
            }],
            ..Settings::default()
        };
        let input = Input {
            id: "sample".into(),
            name: "Sample".into(),
            repo: repo.clone(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: true,
            allowed_scopes: vec![],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: Some(ProjectNotifications {
                source: "custom".into(),
                settings,
                copied_from: None,
            }),
        };
        project::save(&store, input, false, "REGISTER PROJECT sample").unwrap();
        let fetch = |_: &str| {
            Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let (id, _) = project::scan_with(&store, "sample", None, &fetch).unwrap();
        assert_eq!(observe_scan(&store, &id).unwrap().status, "queued");
        assert_eq!(
            preview(&store, "sample").unwrap()["previews"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let (id, _) = project::scan_with(&store, "sample", None, &fetch).unwrap();
        assert_eq!(observe_scan(&store, &id).unwrap().status, "unchanged");
        assert_eq!(store.named_list("outbox").unwrap().len(), 1);
        ignore::change(&store, &id, "dependencies:is-number", 7, false).unwrap();
        assert!(
            preview(&store, "sample").unwrap()["previews"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        ignore::change(&store, &id, "dependencies:is-number", 7, true).unwrap();
        fs::write(repo.join("dirty"), "local").unwrap();
        assert!(
            preview(&store, "sample").unwrap()["previews"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        fs::remove_file(repo.join("dirty")).unwrap();
        let incomplete = |_: &str| {
            Ok(Metadata {
                versions: vec!["7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let (id, _) = project::scan_with(&store, "sample", None, &incomplete).unwrap();
        assert_eq!(observe_scan(&store, &id).unwrap().status, "skipped");
        assert!(
            preview(&store, "sample").unwrap()["previews"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.named_list("outbox").unwrap().len(), 1);
    }
    #[test]
    fn payloads_are_bounded_mention_safe_eleven_channels() {
        for channel in notification_settings::CHANNELS {
            let payload = render(channel, "Fixture", "<@everyone> @channel\n\0")
                .unwrap()
                .to_string();
            assert!(
                !payload.contains("@everyone")
                    && !payload.contains("@channel")
                    && !payload.contains("\\u0000")
            );
        }
        assert_eq!(
            render("discord", "title", "text").unwrap()["allowed_mentions"]["parse"],
            json!([])
        );
    }
}
