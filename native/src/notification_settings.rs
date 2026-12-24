//! Notification configuration only. Never sends messages or stores credentials.
use crate::{Result, approval, scan::hash, state::Store};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CHANNELS: &[&str] = &[
    "email",
    "slack",
    "teams",
    "google_chat",
    "discord",
    "telegram",
    "mattermost",
    "rocket_chat",
    "webex",
    "matrix",
    "custom_webhook",
];
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Recipient {
    pub channel: String,
    pub destination: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_ref: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Events {
    pub updates: bool,
    pub applied: bool,
    pub failures: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub recipients: Vec<Recipient>,
    pub frequency: String,
    pub manager_digest: String,
    pub events: Events,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            recipients: vec![],
            frequency: "on_change".into(),
            manager_digest: "none".into(),
            events: Events {
                updates: true,
                applied: true,
                failures: false,
            },
        }
    }
}
fn email(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b))
        && domain.split('.').count() >= 2
        && domain.split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn validate(settings: &Settings) -> Result<()> {
    if settings.recipients.len() > 50
        || !matches!(
            settings.frequency.as_str(),
            "on_change" | "daily_digest" | "weekly_digest"
        )
        || !matches!(
            settings.manager_digest.as_str(),
            "none" | "daily" | "weekly"
        )
        || settings.enabled
            && (settings.recipients.is_empty()
                || !(settings.events.updates
                    || settings.events.applied
                    || settings.events.failures))
    {
        return Err("Invalid notification settings".into());
    }
    let mut seen = BTreeSet::new();
    for r in &settings.recipients {
        if !CHANNELS.contains(&r.channel.as_str())
            || !matches!(r.role.as_str(), "developer" | "manager")
            || r.destination.is_empty()
            || r.destination.len() > 200
            || r.destination.chars().any(char::is_control)
            || r.destination.contains("://")
            || r.channel == "email" && !email(&r.destination)
            || r.connection_ref.as_ref().is_some_and(|s| {
                s.is_empty()
                    || s.len() > 64
                    || !s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
        {
            return Err("Use an email address or non-secret channel reference, not webhook URLs or credentials".into());
        }
        if !seen.insert((
            r.channel.clone(),
            r.connection_ref.clone(),
            r.destination.to_lowercase(),
            r.role.clone(),
        )) {
            return Err("Duplicate notification recipient".into());
        }
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectNotifications {
    pub source: String,
    pub settings: Settings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copied_from: Option<String>,
}
impl Default for ProjectNotifications {
    fn default() -> Self {
        Self {
            source: "none".into(),
            settings: Settings::default(),
            copied_from: None,
        }
    }
}
pub fn validate_project(p: &ProjectNotifications) -> Result<()> {
    if !matches!(p.source.as_str(), "none" | "custom" | "global-copy")
        || (p.source == "global-copy") != p.copied_from.is_some()
        || p.source == "none" && p.settings.enabled
        || p.copied_from.as_ref().is_some_and(|s| {
            s.len() != 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    {
        return Err("Invalid project notification source".into());
    }
    validate(&p.settings)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GlobalBody {
    settings: Settings,
    updated_at_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Defaults {
    pub settings: Settings,
    pub digest: String,
    pub configured: bool,
}
pub fn defaults(store: &Store) -> Result<Defaults> {
    if let Some((id, body)) = store.named_get::<GlobalBody>("settings", "global-notifications")? {
        validate(&body.settings)?;
        Ok(Defaults {
            settings: body.settings,
            digest: id,
            configured: true,
        })
    } else {
        let settings = Settings::default();
        let id = hash(&serde_json::to_vec(&settings)?);
        Ok(Defaults {
            settings,
            digest: id,
            configured: false,
        })
    }
}
pub fn save_defaults(store: &Store, settings: Settings, confirmation: &str) -> Result<Defaults> {
    if confirmation != "SAVE GLOBAL NOTIFICATIONS" {
        return Err("Notification confirmation mismatch".into());
    }
    validate(&settings)?;
    let current = defaults(store)?;
    let body = GlobalBody {
        settings,
        updated_at_ms: approval::now_ms()?,
    };
    store.named_save(
        "settings",
        "global-notifications",
        &body,
        current.configured.then_some(current.digest.as_str()),
    )?;
    defaults(store)
}
pub fn copy_defaults(store: &Store) -> Result<ProjectNotifications> {
    let current = defaults(store)?;
    Ok(ProjectNotifications {
        source: "global-copy".into(),
        settings: current.settings,
        copied_from: Some(current.digest),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn global_copy_is_snapshot_and_rejects_secret_urls() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::new(&d.path().join("state")).unwrap();
        let mut settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        settings.recipients.push(Recipient {
            channel: "slack".into(),
            destination: "fixture-channel".into(),
            role: "developer".into(),
            connection_ref: None,
        });
        assert!(save_defaults(&s, settings.clone(), "wrong").is_err());
        let one = save_defaults(&s, settings.clone(), "SAVE GLOBAL NOTIFICATIONS").unwrap();
        let cp = copy_defaults(&s).unwrap();
        assert_eq!(cp.copied_from.as_deref(), Some(one.digest.as_str()));
        settings.recipients[0].destination = "new-channel".into();
        save_defaults(&s, settings.clone(), "SAVE GLOBAL NOTIFICATIONS").unwrap();
        assert_eq!(cp.settings.recipients[0].destination, "fixture-channel");
        settings.recipients[0].destination = "https://hooks.example.invalid/secret".into();
        assert!(save_defaults(&s, settings, "SAVE GLOBAL NOTIFICATIONS").is_err());
    }
}
