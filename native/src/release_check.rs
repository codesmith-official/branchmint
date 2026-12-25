//! Opt-in manual or worker-driven plugin release metadata. This is never an updater:
//! TLS authenticates the fixed GitHub endpoint, not a publisher signature.
use crate::{Result, approval::now_ms, npm::strict_version, state::Store};
use serde::{Deserialize, Serialize};
use std::{io::Read, time::Duration};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig, TlsProvider},
};

const INSTALLED: &str = env!("CARGO_PKG_VERSION");
const LISTING: &str =
    "https://api.github.com/repos/codesmith-official/branchmint/releases?per_page=20";
const RELEASES: &str = "https://github.com/codesmith-official/branchmint/releases";
const KEY: &str = "plugin-release-check";
const MAX_BODY: usize = 1024 * 1024;
const HOUR: u64 = 3_600_000;
const RETRY_MIN: u64 = 15 * 60_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    #[default]
    NeverChecked,
    NewerListed,
    NoNewerListed,
    NoEligibleRelease,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    NetworkUnavailable,
    RateLimited,
    MetadataUnavailable,
    InvalidMetadata,
    Interrupted,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Periodic {
    interval_hours: u16,
    next_due_ms: u64,
    failures: u8,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Saved {
    enabled: bool,
    checked_version: Option<String>,
    checked_at_ms: Option<u64>,
    outcome: Outcome,
    candidate: Option<String>,
    candidate_seen_at_ms: Option<u64>,
    failure: Option<Failure>,
    last_noticed_version: Option<String>,
    // Omit absent new fields: old signed manual-only envelopes keep the same
    // canonical body, ID and signature rather than silently losing consent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    periodic: Option<Periodic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_notice: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    installed: &'static str,
    enabled: bool,
    checked_at_ms: Option<u64>,
    outcome: Outcome,
    candidate: Option<String>,
    candidate_seen_at_ms: Option<u64>,
    failure: Option<Failure>,
    new_notice: bool,
    periodic: Option<Periodic>,
    pending_notice: Option<String>,
    metadata_trust: &'static str,
    releases_url: &'static str,
}

impl Saved {
    fn refresh_installed(&mut self) {
        if self.checked_version.as_deref() != Some(INSTALLED) {
            self.checked_version = Some(INSTALLED.into());
            self.checked_at_ms = None;
            self.outcome = Outcome::NeverChecked;
            self.candidate = None;
            self.candidate_seen_at_ms = None;
            self.failure = None;
            self.pending_notice = None;
        }
    }

    fn status(self, new_notice: bool) -> Status {
        Status {
            installed: INSTALLED,
            enabled: self.enabled,
            checked_at_ms: self.checked_at_ms,
            outcome: self.outcome,
            candidate: self.candidate,
            candidate_seen_at_ms: self.candidate_seen_at_ms,
            failure: self.failure,
            new_notice,
            periodic: self.periodic,
            pending_notice: self.pending_notice,
            metadata_trust: "https_metadata_not_signature_verified",
            releases_url: RELEASES,
        }
    }
}

fn load(store: &Store) -> Result<(Option<String>, Saved)> {
    let (id, mut saved) = match store.named_get("settings", KEY)? {
        Some((id, value)) => (Some(id), value),
        None => (None, Saved::default()),
    };
    saved.refresh_installed();
    if saved
        .periodic
        .as_ref()
        .is_some_and(|s| !saved.enabled || !matches!(s.interval_hours, 24 | 168) || s.failures > 30)
    {
        return Err("Invalid plugin release schedule".into());
    }
    Ok((id, saved))
}

pub(crate) fn status(store: &Store) -> Result<Status> {
    Ok(load(store)?.1.status(false))
}

pub(crate) fn set_enabled(store: &Store, enabled: bool, confirmation: &str) -> Result<Status> {
    let expected = if enabled {
        "ENABLE PLUGIN RELEASE CHECK"
    } else {
        "DISABLE PLUGIN RELEASE CHECK"
    };
    if confirmation != expected {
        return Err("Review plugin release-check permission in the local portal".into());
    }
    let _lease = store.operation_lease("settings", KEY)?;
    let (id, mut saved) = load(store)?;
    saved.enabled = enabled;
    if !enabled {
        saved.periodic = None;
        saved.pending_notice = None;
    }
    store.named_save("settings", KEY, &saved, id.as_deref())?;
    Ok(saved.status(false))
}

pub(crate) fn set_schedule(
    store: &Store,
    enabled: bool,
    interval_hours: u16,
    confirmation: &str,
) -> Result<Status> {
    schedule_at(store, enabled, interval_hours, confirmation, now_ms()?)
}

fn schedule_at(
    store: &Store,
    enabled: bool,
    interval_hours: u16,
    confirmation: &str,
    at: u64,
) -> Result<Status> {
    let phrase = if enabled {
        "ENABLE PERIODIC PLUGIN RELEASE CHECK"
    } else {
        "DISABLE PERIODIC PLUGIN RELEASE CHECK"
    };
    if confirmation != phrase || !matches!(interval_hours, 24 | 168) {
        return Err("Review daily or weekly plugin release-check permission locally".into());
    }
    let _lease = store.operation_lease("settings", KEY)?;
    let (id, mut saved) = load(store)?;
    if enabled {
        if !saved.enabled {
            return Err("Enable plugin release checks first".into());
        }
        if !saved
            .periodic
            .as_ref()
            .is_some_and(|s| s.interval_hours == interval_hours)
        {
            saved.periodic = Some(Periodic {
                interval_hours,
                next_due_ms: at,
                failures: 0,
            });
        }
    } else {
        saved.periodic = None;
    }
    store.named_save("settings", KEY, &saved, id.as_deref())?;
    Ok(saved.status(false))
}

pub(crate) fn acknowledge(store: &Store, version: &str) -> Result<Status> {
    let _lease = store.operation_lease("settings", KEY)?;
    let (id, mut saved) = load(store)?;
    if saved.pending_notice.as_deref() != Some(version) {
        return Err("Plugin release notice changed; refresh its status".into());
    }
    saved.pending_notice = None;
    store.named_save("settings", KEY, &saved, id.as_deref())?;
    Ok(saved.status(false))
}

fn backoff(failures: u8) -> u64 {
    (RETRY_MIN * (1u64 << failures.saturating_sub(1).min(5))).min(6 * HOUR)
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

fn candidate(bytes: &[u8], installed: &str) -> std::result::Result<Option<String>, Failure> {
    if bytes.len() > MAX_BODY {
        return Err(Failure::InvalidMetadata);
    }
    let list: Vec<Release> = serde_json::from_slice(bytes).map_err(|_| Failure::InvalidMetadata)?;
    if list.len() > 20 {
        return Err(Failure::InvalidMetadata);
    }
    let installed = strict_version(installed).ok_or(Failure::InvalidMetadata)?;
    Ok(list
        .into_iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            let version = strict_version(&r.tag_name)?;
            // Stable installations never offer an alpha/beta release.
            if !installed.is_prerelease() && (r.prerelease || version.is_prerelease()) {
                return None;
            }
            Some(version)
        })
        .max()
        .map(|v| v.to_string()))
}

fn fetch() -> std::result::Result<Vec<u8>, Failure> {
    let agent = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .timeout_resolve(Some(Duration::from_secs(5)))
        .max_response_header_size(32 * 1024)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent();
    // No query derived from this machine, installed version, repo or package;
    // no authorization token, telemetry or following release-provided URLs.
    let mut response = agent
        .get(LISTING)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "BranchMint-release-check")
        .header("x-github-api-version", "2026-03-10")
        .call()
        .map_err(|_| Failure::NetworkUnavailable)?;
    match response.status().as_u16() {
        200 => {}
        403 | 429 => return Err(Failure::RateLimited),
        _ => return Err(Failure::MetadataUnavailable),
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take((MAX_BODY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::NetworkUnavailable)?;
    if bytes.len() > MAX_BODY {
        return Err(Failure::InvalidMetadata);
    }
    Ok(bytes)
}

pub(crate) fn check(store: &Store) -> Result<Status> {
    check_with(store, fetch)
}

fn check_with(
    store: &Store,
    transport: impl FnOnce() -> std::result::Result<Vec<u8>, Failure>,
) -> Result<Status> {
    check_at(store, &now_ms, transport)
}

fn check_at(
    store: &Store,
    clock: &dyn Fn() -> Result<u64>,
    transport: impl FnOnce() -> std::result::Result<Vec<u8>, Failure>,
) -> Result<Status> {
    let _lease = store.operation_lease("settings", KEY)?;
    let (id, saved) = load(store)?;
    if !saved.enabled {
        return Err("Enable plugin release checks in Settings before checking".into());
    }
    run_check(store, id, saved, clock()?, clock, transport)
}

/// Existing worker only; no API endpoint starts a periodic check.
pub(crate) fn tick(store: &Store) -> Result<Option<String>> {
    Ok(tick_at(store, &now_ms, fetch)?.map(|s| {
        if s.outcome == Outcome::Unavailable {
            "unavailable".into()
        } else {
            "checked".into()
        }
    }))
}

fn tick_at(
    store: &Store,
    clock: &dyn Fn() -> Result<u64>,
    transport: impl FnOnce() -> std::result::Result<Vec<u8>, Failure>,
) -> Result<Option<Status>> {
    let _lease = store.operation_lease("settings", KEY)?;
    let (id, saved) = load(store)?;
    let Some(schedule) = &saved.periodic else {
        return Ok(None);
    };
    let at = clock()?;
    if !saved.enabled || at < schedule.next_due_ms {
        return Ok(None);
    }
    Ok(Some(run_check(store, id, saved, at, clock, transport)?))
}

fn run_check(
    store: &Store,
    id: Option<String>,
    mut saved: Saved,
    at: u64,
    clock: &dyn Fn() -> Result<u64>,
    transport: impl FnOnce() -> std::result::Result<Vec<u8>, Failure>,
) -> Result<Status> {
    // Persist a deferred retry before outbound metadata access. A process stop
    // cannot turn an overdue schedule into a retry on every worker tick.
    saved.checked_at_ms = Some(at);
    saved.outcome = Outcome::Unavailable;
    saved.failure = Some(Failure::Interrupted);
    if let Some(schedule) = &mut saved.periodic {
        schedule.failures = schedule.failures.saturating_add(1).min(30);
        schedule.next_due_ms = at.saturating_add(backoff(schedule.failures));
    }
    let pending = store.named_save("settings", KEY, &saved, id.as_deref())?;
    let result = transport().and_then(|bytes| candidate(&bytes, INSTALLED));
    let now = clock()?;
    saved.checked_at_ms = Some(now);
    saved.failure = None;
    let mut new_notice = false;
    match result {
        Ok(latest) => {
            let no_eligible = latest.is_none();
            saved.candidate = latest.filter(|v| strict_version(v) > strict_version(INSTALLED));
            saved.candidate_seen_at_ms = saved.candidate.as_ref().map(|_| now);
            saved.outcome = if saved.candidate.is_some() {
                Outcome::NewerListed
            } else if no_eligible {
                Outcome::NoEligibleRelease
            } else {
                Outcome::NoNewerListed
            };
            if saved.pending_notice != saved.candidate {
                saved.pending_notice = None;
            }
            if let Some(v) = saved.candidate.as_ref()
                && strict_version(v)
                    > saved
                        .last_noticed_version
                        .as_deref()
                        .and_then(strict_version)
            {
                saved.last_noticed_version = Some(v.clone());
                saved.pending_notice = Some(v.clone());
                new_notice = true;
            }
            if let Some(schedule) = &mut saved.periodic {
                schedule.failures = 0;
                schedule.next_due_ms =
                    now.saturating_add(u64::from(schedule.interval_hours) * HOUR);
            }
        }
        Err(reason) => {
            // Preserve previous candidate as stale; no duplicate new notice.
            saved.outcome = Outcome::Unavailable;
            saved.failure = Some(reason);
            if let Some(schedule) = &mut saved.periodic {
                let delay = if reason == Failure::RateLimited {
                    6 * HOUR
                } else {
                    backoff(schedule.failures)
                };
                schedule.next_due_ms = now.saturating_add(delay);
            }
        }
    }
    store.named_save("settings", KEY, &saved, Some(&pending))?;
    Ok(saved.status(new_notice))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_only_uses_valid_versions_and_channels() {
        let list = br#"[
          {"tag_name":"v0.1.0-alpha.5","draft":false,"prerelease":true,"html_url":"https://evil.invalid/download"},
          {"tag_name":"v0.1.0","draft":false,"prerelease":false},
          {"tag_name":"v0.2.0-beta.1","draft":false,"prerelease":true},
          {"tag_name":"v9.0.0","draft":true,"prerelease":false},
          {"tag_name":"../../malformed","draft":false,"prerelease":false}
        ]"#;
        assert_eq!(
            candidate(list, "0.1.0-alpha.4").unwrap().as_deref(),
            Some("0.2.0-beta.1")
        );
        assert_eq!(candidate(list, "0.1.0").unwrap().as_deref(), Some("0.1.0"));
        assert_eq!(candidate(b"[]", "0.1.0").unwrap(), None);
        assert_eq!(
            candidate(br#"{"tag_name":"1.0.0"}"#, "0.1.0"),
            Err(Failure::InvalidMetadata)
        );
        assert_eq!(
            candidate(&vec![b' '; MAX_BODY + 1], "0.1.0"),
            Err(Failure::InvalidMetadata)
        );
        assert_eq!(
            LISTING,
            "https://api.github.com/repos/codesmith-official/branchmint/releases?per_page=20"
        );
    }

    #[test]
    fn opt_in_persisted_and_new_notice_deduplicated_without_network() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(&directory.path().join("state")).unwrap();
        assert!(!status(&store).unwrap().enabled);
        assert!(check_with(&store, || panic!("disabled must not reach transport")).is_err());
        assert!(set_enabled(&store, true, "wrong").is_err());
        set_enabled(&store, true, "ENABLE PLUGIN RELEASE CHECK").unwrap();
        let newer_version = format!("{}.0.0", strict_version(INSTALLED).unwrap().major + 1);
        let listing = serde_json::to_vec(&serde_json::json!([{
            "tag_name": newer_version, "draft": false, "prerelease": false
        }]))
        .unwrap();
        let newer = || Ok(listing.clone());
        let result = check_with(&store, newer).unwrap();
        assert_eq!(result.outcome, Outcome::NewerListed);
        assert!(result.new_notice);
        assert_eq!(
            result.metadata_trust,
            "https_metadata_not_signature_verified"
        );
        assert!(!status(&store).unwrap().new_notice);
        assert!(!check_with(&store, newer).unwrap().new_notice);
        let unavailable = check_with(&store, || Err(Failure::NetworkUnavailable)).unwrap();
        assert_eq!(unavailable.outcome, Outcome::Unavailable);
        assert_eq!(
            unavailable.candidate.as_deref(),
            Some(newer_version.as_str())
        );
        assert!(!unavailable.new_notice);
        assert!(!check_with(&store, newer).unwrap().new_notice);
        let none = check_with(&store, || Ok(b"[]".to_vec())).unwrap();
        assert_eq!(none.outcome, Outcome::NoEligibleRelease);
        assert_eq!(none.candidate, None);
        let current = check_with(&store, || {
            Ok(serde_json::to_vec(&serde_json::json!([{
                "tag_name": INSTALLED, "draft": false, "prerelease": false
            }]))
            .unwrap())
        })
        .unwrap();
        assert_eq!(current.outcome, Outcome::NoNewerListed);
        let reopened = Store::new(&directory.path().join("state")).unwrap();
        assert!(status(&reopened).unwrap().enabled);
        assert!(!check_with(&reopened, newer).unwrap().new_notice);
        set_enabled(&store, false, "DISABLE PLUGIN RELEASE CHECK").unwrap();
        assert!(check_with(&store, || panic!("disabled must not reach transport")).is_err());
        let file = store.root().join("settings").join(format!("{KEY}.json"));
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        envelope["body"]["enabled"] = serde_json::Value::Bool(true);
        std::fs::write(&file, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(status(&store).is_err());
        assert!(
            check_with(&store, || panic!(
                "tampered permission must not reach transport"
            ))
            .is_err()
        );
    }
    #[test]
    fn old_signed_manual_only_state_remains_valid() {
        #[derive(Clone, Deserialize, Serialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Legacy {
            enabled: bool,
            checked_version: Option<String>,
            checked_at_ms: Option<u64>,
            outcome: Outcome,
            candidate: Option<String>,
            candidate_seen_at_ms: Option<u64>,
            failure: Option<Failure>,
            last_noticed_version: Option<String>,
        }
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(&directory.path().join("state")).unwrap();
        store
            .named_save(
                "settings",
                KEY,
                &Legacy {
                    enabled: true,
                    checked_version: Some(INSTALLED.into()),
                    checked_at_ms: None,
                    outcome: Outcome::NeverChecked,
                    candidate: None,
                    candidate_seen_at_ms: None,
                    failure: None,
                    last_noticed_version: None,
                },
                None,
            )
            .unwrap();
        let old = status(&store).unwrap();
        assert!(old.enabled && old.periodic.is_none() && old.pending_notice.is_none());
        assert!(
            tick_at(&store, &|| Ok(50), || panic!(
                "manual consent is not periodic consent"
            ))
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn periodic_opt_in_catch_up_backoff_and_acknowledgment() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(&directory.path().join("state")).unwrap();
        let enable = "ENABLE PERIODIC PLUGIN RELEASE CHECK";
        let disable = "DISABLE PERIODIC PLUGIN RELEASE CHECK";
        assert!(
            tick_at(&store, &|| Ok(100), || panic!("default off"))
                .unwrap()
                .is_none()
        );
        assert!(schedule_at(&store, true, 24, enable, 100).is_err());
        set_enabled(&store, true, "ENABLE PLUGIN RELEASE CHECK").unwrap();
        assert!(schedule_at(&store, true, 24, "wrong", 100).is_err());
        assert!(schedule_at(&store, true, 1, enable, 100).is_err());
        assert!(
            tick_at(&store, &|| Ok(100), || panic!("manual only"))
                .unwrap()
                .is_none()
        );
        let scheduled = schedule_at(&store, true, 24, enable, 100).unwrap();
        assert_eq!(scheduled.periodic.unwrap().next_due_ms, 100);
        assert!(
            tick_at(&store, &|| Ok(99), || panic!("not due"))
                .unwrap()
                .is_none()
        );
        let target = format!("{}.0.0", strict_version(INSTALLED).unwrap().major + 1);
        let listing = serde_json::to_vec(&serde_json::json!([{
            "tag_name": target, "draft": false, "prerelease": false
        }]))
        .unwrap();
        let newer = || Ok(listing.clone());
        let first = tick_at(&store, &|| Ok(100), newer).unwrap().unwrap();
        assert!(first.new_notice);
        assert_eq!(first.pending_notice.as_deref(), Some(target.as_str()));
        assert_eq!(first.periodic.unwrap().next_due_ms, 100 + 24 * HOUR);
        assert_eq!(
            status(&store).unwrap().pending_notice.as_deref(),
            Some(target.as_str())
        );
        assert!(acknowledge(&store, "wrong version").is_err());
        assert!(
            acknowledge(&store, &target)
                .unwrap()
                .pending_notice
                .is_none()
        );
        let late = 100 + 7 * 24 * HOUR;
        let caught = tick_at(&store, &|| Ok(late), newer).unwrap().unwrap();
        assert!(!caught.new_notice && caught.pending_notice.is_none());
        let due = late + 24 * HOUR;
        assert_eq!(caught.periodic.unwrap().next_due_ms, due);
        assert!(
            tick_at(&store, &|| Ok(late), || panic!("only one catch-up"))
                .unwrap()
                .is_none()
        );
        let failure = tick_at(&store, &|| Ok(due), || Err(Failure::NetworkUnavailable))
            .unwrap()
            .unwrap();
        assert_eq!(failure.outcome, Outcome::Unavailable);
        assert_eq!(failure.candidate.as_deref(), Some(target.as_str()));
        let deferred = failure.periodic.unwrap();
        assert_eq!(deferred.failures, 1);
        assert_eq!(deferred.next_due_ms, due + RETRY_MIN);
        assert!(
            tick_at(&store, &|| Ok(due + 1), || panic!("retry delay"))
                .unwrap()
                .is_none()
        );
        let limited = tick_at(&store, &|| Ok(deferred.next_due_ms), || {
            Err(Failure::RateLimited)
        })
        .unwrap()
        .unwrap();
        let delayed = limited.periodic.unwrap();
        assert_eq!(delayed.failures, 2);
        assert_eq!(delayed.next_due_ms, deferred.next_due_ms + 6 * HOUR);
        let recovered = tick_at(&store, &|| Ok(delayed.next_due_ms), newer)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.periodic.unwrap().failures, 0);
        assert!(!recovered.new_notice);
        let disabled = schedule_at(&store, false, 24, disable, delayed.next_due_ms).unwrap();
        assert!(disabled.enabled && disabled.periodic.is_none());
        assert!(
            tick_at(&store, &|| Ok(late), || panic!("disabled schedule"))
                .unwrap()
                .is_none()
        );
        schedule_at(&store, true, 168, enable, late).unwrap();
        set_enabled(&store, false, "DISABLE PLUGIN RELEASE CHECK").unwrap();
        assert!(status(&store).unwrap().periodic.is_none());
        assert!(
            tick_at(&store, &|| Ok(late), || panic!("master revocation"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn interrupted_periodic_attempt_defers_until_retry() {
        use std::panic::AssertUnwindSafe;
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(&directory.path().join("state")).unwrap();
        set_enabled(&store, true, "ENABLE PLUGIN RELEASE CHECK").unwrap();
        schedule_at(
            &store,
            true,
            24,
            "ENABLE PERIODIC PLUGIN RELEASE CHECK",
            100,
        )
        .unwrap();
        let stopped = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = tick_at(&store, &|| Ok(100), || {
                panic!("simulated interrupted metadata request")
            });
        }));
        assert!(stopped.is_err());
        let pending = status(&store).unwrap();
        assert_eq!(pending.failure, Some(Failure::Interrupted));
        let schedule = pending.periodic.unwrap();
        assert_eq!(schedule.next_due_ms, 100 + RETRY_MIN);
        assert!(
            tick_at(&store, &|| Ok(100), || panic!(
                "no immediate duplicate request"
            ))
            .unwrap()
            .is_none()
        );
        let recovered = tick_at(&store, &|| Ok(schedule.next_due_ms), || Ok(b"[]".to_vec()))
            .unwrap()
            .unwrap();
        assert_eq!(recovered.outcome, Outcome::NoEligibleRelease);
        assert_eq!(recovered.periodic.unwrap().failures, 0);
    }
}
