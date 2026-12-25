//! Signed delivery attempts: pending is durable before transport handoff,
//! unknown/accepted are never retried, only confirmed non-sends may retry.
use crate::{
    Result, approval,
    notification_settings::Recipient,
    outbox::{self, Group},
    project::{self, Binding},
    scan::hash,
    state::Store,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
const MAX_ATTEMPTS: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attempt {
    pub id: String,
    pub project: Binding,
    pub recipient_id: String,
    pub channel: String,
    pub event_ids: Vec<String>,
    pub attempt: usize,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub next_retry: Option<u64>,
    pub status: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    RetryableNotSent { retry_after_ms: u64 },
    PermanentNotSent,
    SmtpNotSent(&'static str),
    Unknown,
}
#[derive(Clone)]
pub struct DispatchRequest {
    pub recipient: Recipient,
    pub payload: Value,
    pub attempt_id: String,
    pub timeout: Duration,
    pub cancelled: Arc<AtomicBool>,
}
pub trait Transport: Send + Sync + 'static {
    fn send(&self, request: DispatchRequest) -> Outcome;
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DispatchResult {
    pub project: String,
    pub status: String,
    pub attempts: Vec<Attempt>,
}
fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn validate(a: &Attempt) -> Result<()> {
    if !valid_digest(&a.id)
        || !valid_digest(&a.recipient_id)
        || a.event_ids.is_empty()
        || a.event_ids.len() > 3
        || a.event_ids.iter().any(|id| !valid_digest(id))
        || a.event_ids.iter().collect::<BTreeSet<_>>().len() != a.event_ids.len()
        || !(1..=MAX_ATTEMPTS).contains(&a.attempt)
        || !matches!(
            a.status.as_str(),
            "pending"
                | "accepted"
                | "retryable_not_sent"
                | "permanent_not_sent"
                | "unknown"
                | "exhausted"
        )
        || (a.status == "pending") != a.finished_at.is_none()
        || (a.status == "retryable_not_sent") != a.next_retry.is_some()
        || a.finished_at.is_some_and(|x| x < a.started_at)
        || a.next_retry.zip(a.finished_at).is_some_and(|(n, f)| n < f)
    {
        return Err("Invalid delivery attempt state".into());
    }
    Ok(())
}
pub fn history(store: &Store, id: &str) -> Result<Vec<Attempt>> {
    project::get(store, id)?;
    let names = store.named_list("delivery")?;
    if names.len() > 10000 {
        return Err("Delivery history limit exceeded".into());
    }
    let mut result = Vec::new();
    for name in names {
        let (_, a) = store
            .named_get::<Attempt>("delivery", &name)?
            .ok_or("Missing delivery record")?;
        validate(&a)?;
        if a.id != name {
            return Err("Delivery record identity mismatch".into());
        }
        if a.project.id == id {
            result.push(a);
        }
    }
    result.sort_by(|a, b| {
        a.started_at
            .cmp(&b.started_at)
            .then(a.attempt.cmp(&b.attempt))
            .then(a.id.cmp(&b.id))
    });
    Ok(result)
}
fn due(group: &Group, at: u64) -> Result<bool> {
    if group.events.iter().any(|e| e.observed_at_ms > at) {
        return Ok(false);
    }
    if group.delivery.frequency == "on_change" {
        return Ok(true);
    }
    Ok(outbox::bucket(at, &group.delivery.frequency, "")? > group.delivery.bucket)
}
fn previous<'a>(
    history: &'a [Attempt],
    binding: &Binding,
    recipient: &str,
    event: &str,
) -> Vec<&'a Attempt> {
    history
        .iter()
        .filter(|a| {
            a.project == *binding
                && a.recipient_id == recipient
                && a.event_ids.iter().any(|id| id == event)
        })
        .collect()
}

fn automatic_fresh(store: &Store, event: &outbox::Event, at: u64) -> bool {
    if event.kind != "updates" {
        return true;
    }
    let Ok(Some(latest)) = project::latest_report(store, &event.project.id, Some(&event.branch))
    else {
        return false;
    };
    if latest.scan_id != event.source_id || latest.stale || !latest.stored.report.root_complete() {
        return false;
    }
    let checked = latest.stored.created_at_ms;
    let Some(age) = at.checked_sub(checked) else {
        return false;
    };
    let Ok(schedule) = crate::scheduler::get(store, &event.project.id) else {
        return false;
    };
    if let Some((_, schedule)) = schedule
        && schedule.enabled
        && schedule.branch == event.branch
    {
        if schedule.project != event.project
            || schedule
                .last_attempt
                .is_some_and(|s| checked < s || checked == s && schedule.last_status != "completed")
        {
            return false;
        }
        return age <= u64::from(schedule.interval_hours) * 3_600_000;
    }
    age <= 24 * 3_600_000
}

fn ready(history: &[Attempt], binding: &Binding, recipient: &str, event: &str, at: u64) -> bool {
    let prior = previous(history, binding, recipient, event);
    prior.len() < MAX_ATTEMPTS
        && prior
            .iter()
            .all(|r| r.status == "retryable_not_sent" && r.next_retry.is_some_and(|t| t <= at))
}
fn attempt_id(
    binding: &Binding,
    dest: &str,
    event_ids: &[String],
    attempt: usize,
) -> Result<String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "Secure random generator failed")?;
    Ok(hash(&serde_json::to_vec(&(
        binding, dest, event_ids, attempt, random,
    ))?))
}
fn handoff(transport: Arc<dyn Transport>, request: DispatchRequest) -> Outcome {
    let timeout = request.timeout;
    let started = Instant::now();
    let cancel = request.cancelled.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let outcome = transport.send(request);
        let _ = tx.send((started.elapsed(), outcome));
    });
    match rx.recv_timeout(timeout.saturating_sub(started.elapsed())) {
        Ok((elapsed, outcome)) if elapsed <= timeout => match outcome {
            Outcome::RetryableNotSent { retry_after_ms } if retry_after_ms > 86_400_000 => {
                Outcome::Unknown
            }
            outcome => outcome,
        },
        _ => {
            cancel.store(true, Ordering::Release);
            Outcome::Unknown
        }
    }
}
/// An explicit one-time email test, not a dependency notification or an automatic send.
/// Persist a pending receipt before handoff to prevent retries after interruption.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestReceipt {
    pub status: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
fn test_key(id: &str, recipient: &Recipient, generation: &str) -> Result<String> {
    Ok(hash(
        format!(
            "{}:{}:{}",
            id,
            outbox::recipient_key(recipient)?,
            generation
        )
        .as_bytes(),
    ))
}
pub fn current_email_test(
    store: &Store,
    id: &str,
    recipient: &Recipient,
    vault: &crate::vault::Vault,
) -> Result<Option<TestReceipt>> {
    if recipient.channel != "email" {
        return Ok(None);
    }
    let Ok(meta) = vault.metadata(recipient) else {
        return Ok(None);
    };
    let key = test_key(id, recipient, &meta.generation)?;
    Ok(store
        .named_get::<TestReceipt>("connection-tests", &key)?
        .map(|(_, receipt)| receipt))
}
pub fn test_email(
    store: &Store,
    id: &str,
    reference: &str,
    confirmation: &str,
) -> Result<TestReceipt> {
    let (binding, profile) = project::get(store, id)?;
    let mut matches = profile
        .notifications
        .settings
        .recipients
        .iter()
        .filter(|r| r.channel == "email" && r.connection_ref.as_deref() == Some(reference));
    let recipient = matches
        .next()
        .ok_or("Email connection is not configured for this project")?;
    if matches.next().is_some() || confirmation != format!("TEST EMAIL {}", recipient.destination) {
        return Err("Review and confirm the exact email recipient".into());
    }
    let vault = crate::vault::Vault::new(store, Arc::new(crate::vault::NativeBackend));
    let meta = vault.metadata(recipient)?;
    let credential = vault.resolve_generation(recipient, Some(&meta.generation))?;
    let transport = Arc::new(crate::provider::ProviderTransport::bound(Arc::new(
        move |_| Ok(credential.clone()),
    )));
    test_email_attempt(store, &binding, recipient, &meta.generation, transport)
}
fn test_email_attempt(
    store: &Store,
    binding: &Binding,
    recipient: &Recipient,
    generation: &str,
    transport: Arc<dyn Transport>,
) -> Result<TestReceipt> {
    let _project = store.operation_lease("projects", &binding.id)?;
    let key = test_key(&binding.id, recipient, generation)?;
    let _lease = store.operation_lease("connection-tests", &key)?;
    if let Some((_, previous)) = store.named_get::<TestReceipt>("connection-tests", &key)? {
        return Ok(previous);
    }
    let (current, profile) = project::get(store, &binding.id)?;
    if current != *binding
        || recipient.channel != "email"
        || !profile
            .notifications
            .settings
            .recipients
            .contains(recipient)
    {
        return Err("Project settings changed; review the recipient again".into());
    }
    let mut result = TestReceipt {
        status: "pending".into(),
        started_at: approval::now_ms()?,
        finished_at: None,
        reason: None,
    };
    let stamp = store.named_save("connection-tests", &key, &result, None)?;
    let outcome = handoff(
        transport,
        DispatchRequest {
            recipient: recipient.clone(),
            payload: serde_json::json!({
                "subject":"BranchMint connection test",
                "text":"Your BranchMint email connection test was requested from the local portal. This is a test message, not a dependency update report."
            }),
            attempt_id: key.clone(),
            timeout: Duration::from_secs(15),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
    );
    result.reason = match &outcome {
        Outcome::SmtpNotSent(code) => Some((*code).to_owned()),
        Outcome::RetryableNotSent { .. } => Some("smtp_temporary_rejection".into()),
        Outcome::Unknown => Some("transport_uncertain".into()),
        Outcome::PermanentNotSent => Some("not_sent_unspecified".into()),
        Outcome::Accepted => None,
    };
    result.status = match outcome {
        Outcome::Accepted => "accepted",
        Outcome::PermanentNotSent | Outcome::SmtpNotSent(_) => "permanent_not_sent",
        Outcome::RetryableNotSent { .. } => "retryable_not_sent",
        Outcome::Unknown => "unknown",
    }
    .into();
    result.finished_at = Some(approval::now_ms()?.max(result.started_at));
    store.named_save("connection-tests", &key, &result, Some(&stamp))?;
    Ok(result)
}
#[derive(Clone, Debug)]
pub struct Options<'a> {
    pub confirmation: &'a str,
    pub expected_project_digest: Option<&'a str>,
    pub timeout_ms: u64,
    pub automatic: bool,
}
pub fn dispatch(
    store: &Store,
    id: &str,
    transport: Arc<dyn Transport>,
    options: Options<'_>,
    recipient_ready: &dyn Fn(&Recipient) -> bool,
) -> Result<DispatchResult> {
    dispatch_at(
        store,
        id,
        transport,
        options,
        recipient_ready,
        &approval::now_ms,
    )
}
fn dispatch_at(
    store: &Store,
    id: &str,
    transport: Arc<dyn Transport>,
    options: Options<'_>,
    recipient_ready: &dyn Fn(&Recipient) -> bool,
    clock: &dyn Fn() -> Result<u64>,
) -> Result<DispatchResult> {
    if options.confirmation != format!("DELIVER PROJECT {id}")
        || !(1..=60_000).contains(&options.timeout_ms)
    {
        return Err("Delivery confirmation or timeout invalid".into());
    }
    let _lease = match store.operation_lease("delivery", id) {
        Ok(x) => x,
        Err(_) => {
            return Ok(DispatchResult {
                project: id.into(),
                status: "busy".into(),
                attempts: vec![],
            });
        }
    };
    let (_, groups, _) = outbox::eligible_groups(store, id)?;
    let (binding, _) = project::get(store, id)?;
    if options
        .expected_project_digest
        .is_some_and(|d| d != binding.digest)
    {
        return Err("Project changed after delivery confirmation".into());
    }
    let mut history = history(store, id)?;
    let mut result = Vec::new();
    let at = clock()?;
    for group in groups {
        if result.len() >= 10 {
            break;
        }
        if !due(&group, at)? {
            continue;
        }
        let selected = group
            .events
            .iter()
            .filter(|e| {
                (!options.automatic || automatic_fresh(store, e, at))
                    && ready(&history, &binding, &group.delivery.recipient_id, &e.id, at)
            })
            .take(3)
            .map(|e| e.id.clone())
            .collect::<Vec<_>>();
        if selected.is_empty() {
            continue;
        }
        let (profile, current, _) = outbox::eligible_groups(store, id)?;
        let (current_binding, _) = project::get(store, id)?;
        if current_binding != binding {
            break;
        }
        let Some(found) = current.into_iter().find(|g| g.delivery == group.delivery) else {
            continue;
        };
        if !due(&found, at)? {
            continue;
        }
        let events = found
            .events
            .into_iter()
            .filter(|e| {
                selected.contains(&e.id) && (!options.automatic || automatic_fresh(store, e, at))
            })
            .collect::<Vec<_>>();
        if events.is_empty() {
            continue;
        }
        let Some(recipient) = profile
            .notifications
            .settings
            .recipients
            .iter()
            .find(|r| outbox::recipient_key(r).is_ok_and(|d| d == group.delivery.recipient_id))
        else {
            continue;
        };
        if recipient.connection_ref.is_none()
            || recipient.channel != group.delivery.channel
            || !recipient_ready(recipient)
        {
            continue;
        }
        let mut event_ids = events.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        event_ids.sort();
        let attempt = 1 + event_ids
            .iter()
            .map(|event| previous(&history, &binding, &group.delivery.recipient_id, event).len())
            .max()
            .unwrap_or(0);
        let mut record = Attempt {
            id: attempt_id(&binding, &group.delivery.recipient_id, &event_ids, attempt)?,
            project: binding.clone(),
            recipient_id: group.delivery.recipient_id.clone(),
            channel: recipient.channel.clone(),
            event_ids,
            attempt,
            started_at: clock()?,
            finished_at: None,
            next_retry: None,
            status: "pending".into(),
        };
        validate(&record)?;
        let payload = outbox::payload(
            &profile,
            &Group {
                delivery: found.delivery,
                events,
            },
            false,
        )?;
        let before = store.named_save("delivery", &record.id, &record, None)?;
        let outcome = handoff(
            transport.clone(),
            DispatchRequest {
                recipient: recipient.clone(),
                payload,
                attempt_id: record.id.clone(),
                timeout: Duration::from_millis(options.timeout_ms),
                cancelled: Arc::new(AtomicBool::new(false)),
            },
        );
        let finished = clock()?.max(record.started_at);
        record.finished_at = Some(finished);
        match outcome {
            Outcome::Accepted => record.status = "accepted".into(),
            Outcome::PermanentNotSent | Outcome::SmtpNotSent(_) => {
                record.status = "permanent_not_sent".into()
            }
            Outcome::Unknown => record.status = "unknown".into(),
            Outcome::RetryableNotSent { retry_after_ms } if attempt < MAX_ATTEMPTS => {
                record.status = "retryable_not_sent".into();
                record.next_retry = Some(
                    finished
                        .saturating_add((5 * 60_000u64 * (1 << (attempt - 1))).max(retry_after_ms)),
                );
            }
            Outcome::RetryableNotSent { .. } => record.status = "exhausted".into(),
        }
        validate(&record)?;
        store.named_save("delivery", &record.id, &record, Some(&before))?;
        history.push(record.clone());
        result.push(record);
    }
    Ok(DispatchResult {
        project: id.into(),
        status: "checked".into(),
        attempts: result,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Slow;
    impl Transport for Slow {
        fn send(&self, r: DispatchRequest) -> Outcome {
            thread::sleep(Duration::from_millis(30));
            if r.cancelled.load(Ordering::Acquire) {
                Outcome::Unknown
            } else {
                Outcome::Accepted
            }
        }
    }
    #[test]
    fn timeout_is_unknown() {
        let request = DispatchRequest {
            recipient: Recipient {
                channel: "slack".into(),
                destination: "fixture".into(),
                role: "developer".into(),
                connection_ref: Some("fixture".into()),
            },
            payload: serde_json::json!({}),
            attempt_id: "fixture".into(),
            timeout: Duration::from_millis(1),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(handoff(Arc::new(Slow), request), Outcome::Unknown);
    }

    #[test]
    fn retry_and_unknown_history_rules() {
        let b = Binding {
            id: "test".into(),
            digest: "a".repeat(64),
        };
        let mut a = Attempt {
            id: "b".repeat(64),
            project: b.clone(),
            recipient_id: "c".repeat(64),
            channel: "slack".into(),
            event_ids: vec!["d".repeat(64)],
            attempt: 1,
            started_at: 100,
            finished_at: None,
            next_retry: None,
            status: "pending".into(),
        };
        assert!(validate(&a).is_ok());
        assert!(!ready(
            &[a.clone()],
            &b,
            &a.recipient_id,
            &a.event_ids[0],
            1_000_000
        ));
        a.status = "unknown".into();
        a.finished_at = Some(200);
        assert!(!ready(
            &[a.clone()],
            &b,
            &a.recipient_id,
            &a.event_ids[0],
            1_000_000
        ));
        a.status = "retryable_not_sent".into();
        a.next_retry = Some(500);
        assert!(validate(&a).is_ok());
        assert!(!ready(
            &[a.clone()],
            &b,
            &a.recipient_id,
            &a.event_ids[0],
            499
        ));
        assert!(ready(
            &[a.clone()],
            &b,
            &a.recipient_id,
            &a.event_ids[0],
            500
        ));
        assert!(!ready(
            &[a.clone(), a.clone(), a.clone(), a.clone()],
            &b,
            &a.recipient_id,
            &a.event_ids[0],
            1_000_000
        ));
    }
    struct MockSend {
        result: Outcome,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl Transport for MockSend {
        fn send(&self, _: DispatchRequest) -> Outcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }
    #[test]
    fn durable_delivery_dedup_and_timed_retry() {
        use crate::{
            notification_settings::{ProjectNotifications, Settings},
            project::Input,
            repository,
            scan::Metadata,
        };
        use base64::{Engine, engine::general_purpose::STANDARD};
        use serde_json::json;
        use std::{cell::Cell, fs};
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"is-number":"6.0.0"}});
        let l = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([0u8;64]))}}});
        fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_vec(&l).unwrap(),
        )
        .unwrap();
        repository::git(&repo, &["add", "."]).unwrap();
        repository::git(&repo, &["commit", "-m", "fixture"]).unwrap();
        let store = Store::new(&root.join("state")).unwrap();
        let settings = Settings {
            enabled: true,
            recipients: vec![Recipient {
                channel: "slack".into(),
                destination: "test-channel".into(),
                role: "developer".into(),
                connection_ref: Some("fixture".into()),
            }],
            ..Settings::default()
        };
        let input = Input {
            id: "sample".into(),
            name: "Sample".into(),
            repo,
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
        let (binding, _) = project::save(&store, input, false, "REGISTER PROJECT sample").unwrap();
        let fetch = |_: &str| {
            Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let (scan_id, _) = project::scan_with(&store, "sample", None, &fetch).unwrap();
        assert_eq!(
            outbox::observe_scan(&store, &scan_id).unwrap().status,
            "queued"
        );
        let at = Cell::new(approval::now_ms().unwrap());
        let clock = || Ok(at.get());
        let mock = Arc::new(MockSend {
            result: Outcome::RetryableNotSent {
                retry_after_ms: 600_000,
            },
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let opts = || Options {
            confirmation: "DELIVER PROJECT sample",
            expected_project_digest: Some(&binding.digest),
            timeout_ms: 1000,
            automatic: false,
        };
        assert!(
            dispatch_at(
                &store,
                "sample",
                mock.clone(),
                Options {
                    confirmation: "wrong",
                    ..opts()
                },
                &|_| true,
                &clock
            )
            .is_err()
        );
        let one = dispatch_at(&store, "sample", mock.clone(), opts(), &|_| true, &clock).unwrap();
        assert_eq!(one.attempts.len(), 1);
        assert_eq!(one.attempts[0].status, "retryable_not_sent");
        assert_eq!(one.attempts[0].next_retry, Some(at.get() + 600_000));
        assert!(
            dispatch_at(&store, "sample", mock.clone(), opts(), &|_| true, &clock)
                .unwrap()
                .attempts
                .is_empty()
        );
        at.set(at.get() + 600_000);
        let accepted = Arc::new(MockSend {
            result: Outcome::Accepted,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let two = dispatch_at(
            &store,
            "sample",
            accepted.clone(),
            opts(),
            &|_| true,
            &clock,
        )
        .unwrap();
        assert_eq!(two.attempts[0].status, "accepted");
        assert_eq!(two.attempts[0].attempt, 2);
        assert!(
            dispatch_at(
                &store,
                "sample",
                accepted.clone(),
                opts(),
                &|_| true,
                &clock
            )
            .unwrap()
            .attempts
            .is_empty()
        );
        assert_eq!(accepted.calls.load(Ordering::SeqCst), 1);
        assert_eq!(history(&store, "sample").unwrap().len(), 2);
        // Connection tests are deliberately separate from dependency outbox events.
        let email = Recipient {
            channel: "email".into(),
            destination: "fixture@example.invalid".into(),
            role: "developer".into(),
            connection_ref: Some("smtp-fixture".into()),
        };
        let (_, profile) = project::get(&store, "sample").unwrap();
        let input = Input {
            id: "smtp-fixture".into(),
            name: "Email fixture".into(),
            repo: profile.repo.clone(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: false,
            allowed_scopes: vec![],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: Some(ProjectNotifications {
                source: "custom".into(),
                settings: Settings {
                    enabled: true,
                    recipients: vec![email.clone()],
                    ..Settings::default()
                },
                copied_from: None,
            }),
        };
        let (smtp_binding, _) =
            project::save(&store, input, false, "REGISTER PROJECT smtp-fixture").unwrap();
        let smtp = Arc::new(MockSend {
            result: Outcome::Accepted,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let first = test_email_attempt(
            &store,
            &smtp_binding,
            &email,
            "fixture-generation",
            smtp.clone(),
        )
        .unwrap();
        let replay = test_email_attempt(
            &store,
            &smtp_binding,
            &email,
            "fixture-generation",
            smtp.clone(),
        )
        .unwrap();
        assert_eq!(first.status, "accepted");
        assert_eq!(first.reason, None);
        // Old signed receipts must serialize identically (do not inject a null reason).
        let old = serde_json::json!({"status":"permanent_not_sent","startedAt":1,"finishedAt":2});
        let parsed: TestReceipt = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), old);
        let rejected = Arc::new(MockSend {
            result: Outcome::SmtpNotSent("smtp_permanent_rejection"),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let failure = test_email_attempt(
            &store,
            &smtp_binding,
            &email,
            "fixture-rejected",
            rejected.clone(),
        )
        .unwrap();
        assert_eq!(failure.status, "permanent_not_sent");
        assert_eq!(failure.reason.as_deref(), Some("smtp_permanent_rejection"));
        assert_eq!(
            test_email_attempt(
                &store,
                &smtp_binding,
                &email,
                "fixture-rejected",
                rejected.clone()
            )
            .unwrap(),
            failure
        );
        assert_eq!(rejected.calls.load(Ordering::SeqCst), 1);
        assert_eq!(first, replay);
        assert_eq!(smtp.calls.load(Ordering::SeqCst), 1);
        let unknown = Arc::new(MockSend {
            result: Outcome::Unknown,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        assert_eq!(
            test_email_attempt(
                &store,
                &smtp_binding,
                &email,
                "fixture-rotated",
                unknown.clone()
            )
            .unwrap()
            .status,
            "unknown"
        );
        assert_eq!(
            test_email_attempt(
                &store,
                &smtp_binding,
                &email,
                "fixture-rotated",
                unknown.clone()
            )
            .unwrap()
            .status,
            "unknown"
        );
        assert_eq!(unknown.calls.load(Ordering::SeqCst), 1);
        let key = test_key(&smtp_binding.id, &email, "fixture-rotated").unwrap();
        let (_, receipt) = store
            .named_get::<TestReceipt>("connection-tests", &key)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.reason.as_deref(), Some("transport_uncertain"));
        assert!(history(&store, "smtp-fixture").unwrap().is_empty());
    }
}
