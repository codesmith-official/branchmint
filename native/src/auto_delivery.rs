//! Automatic delivery is distinct from automatic scanning and requires saved
//! consent tied to the exact project, recipient identities and credential generations.
use crate::{
    Result, approval,
    delivery::{self, DispatchResult, Options},
    notification_settings::Recipient,
    outbox,
    project::{self, Binding},
    provider::ProviderTransport,
    scan::hash,
    scheduler,
    state::Store,
    vault::Vault,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    pub recipient_id: String,
    pub generation: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Preview {
    pub project: Binding,
    pub recipients: Vec<Target>,
    pub config_digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub project: Binding,
    pub enabled: bool,
    pub recipients: Vec<Target>,
    pub updated_at_ms: u64,
}
pub fn preview(store: &Store, vault: &Vault, id: &str) -> Result<Preview> {
    let (binding, p) = project::get(store, id)?;
    let mut recipients = Vec::new();
    if p.notifications.settings.enabled {
        for r in &p.notifications.settings.recipients {
            if let Ok(c) = vault.metadata(r)
                && vault.resolve_generation(r, Some(&c.generation)).is_ok()
            {
                recipients.push(Target {
                    recipient_id: outbox::recipient_key(r)?,
                    generation: c.generation,
                });
            }
        }
    }
    recipients.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
    let config_digest = hash(&serde_json::to_vec(&recipients)?);
    Ok(Preview {
        project: binding,
        recipients,
        config_digest,
    })
}
pub fn get(store: &Store, id: &str) -> Result<Option<(String, Policy)>> {
    let value = store.named_get::<Policy>("policies", id)?;
    if let Some((_, p)) = &value
        && (p.project.id != id
            || p.recipients.len() > 50
            || p.enabled == p.recipients.is_empty()
            || p.recipients
                .iter()
                .map(|r| &r.recipient_id)
                .collect::<BTreeSet<_>>()
                .len()
                != p.recipients.len())
    {
        return Err("Invalid automatic delivery policy".into());
    }
    Ok(value)
}
#[derive(Clone, Debug)]
pub struct Configure<'a> {
    pub enabled: bool,
    pub confirmation: &'a str,
    pub expected_project_digest: Option<&'a str>,
    pub expected_config_digest: Option<&'a str>,
}
pub fn configure(store: &Store, vault: &Vault, id: &str, options: Configure<'_>) -> Result<Policy> {
    let verb = if options.enabled { "ENABLE" } else { "DISABLE" };
    if options.confirmation != format!("{verb} AUTO DELIVERY {id}") {
        return Err("Automatic delivery confirmation mismatch".into());
    }
    let _lease = store.operation_lease("policies", id)?;
    let p = preview(store, vault, id)?;
    if options.enabled
        && (p.recipients.is_empty()
            || options.expected_project_digest != Some(p.project.digest.as_str())
            || options.expected_config_digest != Some(p.config_digest.as_str()))
    {
        return Err(
            "Displayed automatic delivery scope changed or no connections configured".into(),
        );
    }
    let previous = get(store, id)?;
    let policy = Policy {
        project: p.project,
        enabled: options.enabled,
        recipients: if options.enabled {
            p.recipients
        } else {
            vec![]
        },
        updated_at_ms: approval::now_ms()?,
    };
    store.named_save(
        "policies",
        id,
        &policy,
        previous.as_ref().map(|(d, _)| d.as_str()),
    )?;
    Ok(policy)
}
pub fn allowed(
    store: &Store,
    vault: &Vault,
    id: &str,
    approved: &Policy,
    r: &Recipient,
) -> Result<String> {
    let (_, current) = get(store, id)?.ok_or("Automatic delivery not authorized")?;
    let (binding, p) = project::get(store, id)?;
    if !current.enabled
        || current != *approved
        || current.project != binding
        || !p.notifications.settings.enabled
        || !p.notifications.settings.recipients.contains(r)
    {
        return Err("Automatic delivery permission changed".into());
    }
    let key = outbox::recipient_key(r)?;
    let target = current
        .recipients
        .iter()
        .find(|t| t.recipient_id == key)
        .ok_or("Recipient not authorized")?;
    let record = vault.metadata(r)?;
    if target.generation != record.generation {
        return Err("Credential generation changed; reauthorize delivery".into());
    }
    Ok(record.generation)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerTick {
    pub scans: Vec<scheduler::Tick>,
    pub deliveries: Vec<DispatchResult>,
    pub delivery_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_release: Option<String>,
}
/// An installed and explicitly started local worker is the only production
/// caller. No background service is registered by this function itself.
pub fn worker_tick(store: &Store, vault: Arc<Vault>) -> Result<WorkerTick> {
    // Independent global release metadata; no project scope or delivery transport.
    // A corrupt/locked release record cannot stop project checks or enable sends.
    let plugin_release =
        crate::release_check::tick(store).unwrap_or_else(|_| Some("state_unavailable".into()));
    let scans = scheduler::tick(store)?;
    let mut deliveries = Vec::new();
    let mut delivery_errors = Vec::new();
    for (binding, _) in project::list(store)? {
        let policy = match get(store, &binding.id) {
            Ok(Some((_, policy))) => policy,
            Ok(None) => continue,
            Err(_) => {
                delivery_errors.push(binding.id.clone());
                continue;
            }
        };
        if !policy.enabled || policy.project != binding {
            continue;
        }
        let owned = store.clone();
        let vault2 = vault.clone();
        let pid = binding.id.clone();
        let policy2 = policy.clone();
        let transport = Arc::new(ProviderTransport::bound(Arc::new(move |r| {
            let generation = allowed(&owned, &vault2, &pid, &policy2, r)?;
            vault2.resolve_generation(r, Some(&generation))
        })));
        let result = delivery::dispatch(
            store,
            &binding.id,
            transport,
            Options {
                confirmation: &format!("DELIVER PROJECT {}", binding.id),
                expected_project_digest: Some(&binding.digest),
                timeout_ms: 15_000,
                automatic: true,
            },
            &|r| allowed(store, &vault, &binding.id, &policy, r).is_ok(),
        );
        match result {
            Ok(result) if !result.attempts.is_empty() => deliveries.push(result),
            Ok(_) => {}
            Err(_) => delivery_errors.push(binding.id),
        }
    }
    Ok(WorkerTick {
        scans,
        deliveries,
        delivery_errors,
        plugin_release,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        notification_settings::{ProjectNotifications, Settings},
        vault::SecretBackend,
    };
    use std::{collections::BTreeMap, fs, process::Command, sync::Mutex};
    #[derive(Default)]
    struct Mock(Mutex<BTreeMap<String, String>>);
    impl SecretBackend for Mock {
        fn set(&self, a: &str, s: &str) -> Result<()> {
            self.0.lock().unwrap().insert(a.into(), s.into());
            Ok(())
        }
        fn get(&self, a: &str) -> Result<String> {
            self.0
                .lock()
                .unwrap()
                .get(a)
                .cloned()
                .ok_or_else(|| "Missing fixture secret".into())
        }
        fn remove(&self, a: &str) -> Result<()> {
            self.0.lock().unwrap().remove(a);
            Ok(())
        }
    }
    #[test]
    fn auto_delivery_requires_exact_generation_and_revocation() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("repo");
        fs::create_dir(&root).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&root)
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            )
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        fs::write(root.join("README.md"), "Fixture").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "fixture"]);
        let store = Store::new(&d.path().join("state")).unwrap();
        let r = Recipient {
            channel: "slack".into(),
            destination: "fixture".into(),
            role: "developer".into(),
            connection_ref: Some("fixture".into()),
        };
        let settings = Settings {
            enabled: true,
            recipients: vec![r.clone()],
            ..Settings::default()
        };
        let input = project::Input {
            id: "fixture".into(),
            name: "Fixture".into(),
            repo: root,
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
                settings,
                copied_from: None,
            }),
        };
        project::save(&store, input, false, "REGISTER PROJECT fixture").unwrap();
        let v = Vault::new(&store, Arc::new(Mock::default()));
        let preview1 = preview(&store, &v, "fixture").unwrap();
        assert!(preview1.recipients.is_empty());
        let a = "https://hooks.slack.com/services/T1/B1/abcdefghijklmnop";
        let b = "https://hooks.slack.com/services/T2/B2/abcdefghijklmnop";
        v.save(&r, a, "SAVE CONNECTION fixture").unwrap();
        let first = preview(&store, &v, "fixture").unwrap();
        let configure_enabled = |p: &Preview| {
            configure(
                &store,
                &v,
                "fixture",
                Configure {
                    enabled: true,
                    confirmation: "ENABLE AUTO DELIVERY fixture",
                    expected_project_digest: Some(&p.project.digest),
                    expected_config_digest: Some(&p.config_digest),
                },
            )
        };
        assert!(configure_enabled(&preview1).is_err());
        let policy = configure_enabled(&first).unwrap();
        assert!(allowed(&store, &v, "fixture", &policy, &r).is_ok());
        v.save(&r, b, "SAVE CONNECTION fixture").unwrap();
        assert!(allowed(&store, &v, "fixture", &policy, &r).is_err());
        assert!(configure_enabled(&first).is_err());
        let second = preview(&store, &v, "fixture").unwrap();
        let policy = configure_enabled(&second).unwrap();
        assert!(allowed(&store, &v, "fixture", &policy, &r).is_ok());
        configure(
            &store,
            &v,
            "fixture",
            Configure {
                enabled: false,
                confirmation: "DISABLE AUTO DELIVERY fixture",
                expected_project_digest: None,
                expected_config_digest: None,
            },
        )
        .unwrap();
        assert!(allowed(&store, &v, "fixture", &policy, &r).is_err());
    }
}
