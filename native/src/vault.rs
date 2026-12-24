//! OS-protected notification credentials. Only exact recipient identity and
//! generation/HMAC evidence are saved in signed ordinary configuration.
use crate::{
    Result, notification_settings::Recipient, outbox::recipient_key, scan::hash, state::Store,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub trait SecretBackend: Send + Sync + 'static {
    fn set(&self, account: &str, secret: &str) -> Result<()>;
    fn get(&self, account: &str) -> Result<String>;
    fn remove(&self, account: &str) -> Result<()>;
}
pub struct NativeBackend;
fn entry(account: &str) -> Result<keyring::Entry> {
    if account.len() != 64
        || !account
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("Invalid BranchMint credential account".into());
    }
    keyring::Entry::new("BranchMint.native.v2", account)
        .map_err(|_| "OS secure credential store unavailable".into())
}
impl SecretBackend for NativeBackend {
    fn set(&self, account: &str, secret: &str) -> Result<()> {
        entry(account)?
            .set_password(secret)
            .map_err(|_| "OS credential write failed".into())
    }
    fn get(&self, account: &str) -> Result<String> {
        entry(account)?
            .get_password()
            .map_err(|_| "OS credential unavailable".into())
    }
    fn remove(&self, account: &str) -> Result<()> {
        entry(account)?
            .delete_credential()
            .map_err(|_| "OS credential cleanup failed".into())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connection {
    pub reference: String,
    pub recipient_id: String,
    pub channel: String,
    pub generation: String,
    pub secret_tag: String,
}
pub struct Vault {
    store: Store,
    backend: Arc<dyn SecretBackend>,
}
impl Vault {
    pub fn new(store: &Store, backend: Arc<dyn SecretBackend>) -> Self {
        Self {
            store: store.clone(),
            backend,
        }
    }
    fn key(reference: &str) -> Result<String> {
        if reference.is_empty()
            || reference.len() > 64
            || !reference
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            || !reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("Invalid connection reference".into());
        }
        Ok(hash(reference.as_bytes()))
    }
    pub fn metadata(&self, recipient: &Recipient) -> Result<Connection> {
        let reference = recipient
            .connection_ref
            .as_deref()
            .ok_or("Connection reference required")?;
        let key = Self::key(reference)?;
        let (_, record) = self
            .store
            .named_get::<Connection>("connections", &key)?
            .ok_or("Provider connection not configured")?;
        if record.reference != reference
            || record.recipient_id != recipient_key(recipient)?
            || record.channel != recipient.channel
        {
            return Err("Connection is bound to a different recipient".into());
        }
        Ok(record)
    }
    pub fn save(
        &self,
        recipient: &Recipient,
        secret: &str,
        confirmation: &str,
    ) -> Result<Connection> {
        let reference = recipient
            .connection_ref
            .as_deref()
            .ok_or("Connection reference required")?;
        if confirmation != format!("SAVE CONNECTION {reference}") {
            return Err("Connection confirmation mismatch".into());
        }
        crate::provider::validate_connection(recipient, secret)?;
        let key = Self::key(reference)?;
        let _lease = self.store.operation_lease("connections", &key)?;
        let existing = self.store.named_get::<Connection>("connections", &key)?;
        let identity = recipient_key(recipient)?;
        if existing.as_ref().is_some_and(|(_, r)| {
            r.reference != reference || r.recipient_id != identity || r.channel != recipient.channel
        }) {
            return Err("Connection reference is already bound to another recipient".into());
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| "Secure random generator failed")?;
        let generation = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let recipient_id = recipient_key(recipient)?;
        let tag = self.store.secret_tag(&generation, &recipient_id, secret)?;
        self.backend.set(&generation, secret)?;
        let stored = self.backend.get(&generation);
        if !stored.is_ok_and(|s| {
            self.store
                .verify_secret_tag(&generation, &recipient_id, &s, &tag)
                .is_ok()
        }) {
            let _ = self.backend.remove(&generation);
            return Err("Credential readback failed".into());
        }
        let record = Connection {
            reference: reference.into(),
            recipient_id,
            channel: recipient.channel.clone(),
            generation: generation.clone(),
            secret_tag: tag,
        };
        if let Err(e) = self.store.named_save(
            "connections",
            &key,
            &record,
            existing.as_ref().map(|(id, _)| id.as_str()),
        ) {
            let _ = self.backend.remove(&generation);
            return Err(e);
        }
        // The new generation is authoritative; obsolete credentials cannot be used.
        // Best-effort cleanup touches only the old BranchMint-owned generation.
        if let Some((_, old)) = existing {
            let _ = self.backend.remove(&old.generation);
        }
        Ok(record)
    }
    pub fn resolve(&self, recipient: &Recipient) -> Result<String> {
        self.resolve_generation(recipient, None)
    }
    pub fn resolve_generation(
        &self,
        recipient: &Recipient,
        expected: Option<&str>,
    ) -> Result<String> {
        let reference = recipient
            .connection_ref
            .as_deref()
            .ok_or("Connection reference required")?;
        let key = Self::key(reference)?;
        let _lease = self.store.operation_lease("connections", &key)?;
        let record = self.metadata(recipient)?;
        if expected.is_some_and(|e| e != record.generation) {
            return Err("Credential generation changed".into());
        }
        let secret = self.backend.get(&record.generation)?;
        self.store.verify_secret_tag(
            &record.generation,
            &record.recipient_id,
            &secret,
            &record.secret_tag,
        )?;
        crate::provider::validate_connection(recipient, &secret)?;
        Ok(secret)
    }
    pub fn ready(&self, recipient: &Recipient) -> bool {
        self.resolve(recipient).is_ok()
    }
    pub fn remove(&self, recipient: &Recipient, confirmation: &str) -> Result<()> {
        let reference = recipient
            .connection_ref
            .as_deref()
            .ok_or("Connection reference required")?;
        if confirmation != format!("REMOVE CONNECTION {reference}") {
            return Err("Connection removal confirmation mismatch".into());
        }
        let key = Self::key(reference)?;
        let _lease = self.store.operation_lease("connections", &key)?;
        let record = self.metadata(recipient)?;
        let (digest, current) = self
            .store
            .named_get::<Connection>("connections", &key)?
            .ok_or("Connection not found")?;
        if current != record {
            return Err("Connection changed concurrently".into());
        }
        self.backend.remove(&record.generation)?;
        self.store
            .named_remove::<Connection>("connections", &key, &digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, sync::Mutex};
    #[derive(Default)]
    struct Mock {
        values: Mutex<BTreeMap<String, String>>,
    }
    impl SecretBackend for Mock {
        fn set(&self, a: &str, s: &str) -> Result<()> {
            self.values.lock().unwrap().insert(a.into(), s.into());
            Ok(())
        }
        fn get(&self, a: &str) -> Result<String> {
            self.values
                .lock()
                .unwrap()
                .get(a)
                .cloned()
                .ok_or_else(|| "Credential unavailable".into())
        }
        fn remove(&self, a: &str) -> Result<()> {
            self.values.lock().unwrap().remove(a);
            Ok(())
        }
    }
    #[test]
    fn exact_recipient_rotation_and_secret_tampering() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(&temp.path().join("state")).unwrap();
        let backend = Arc::new(Mock::default());
        let vault = Vault::new(&store, backend.clone());
        let r = Recipient {
            channel: "slack".into(),
            destination: "fixture-channel".into(),
            role: "developer".into(),
            connection_ref: Some("fixture".into()),
        };
        let a = "https://hooks.slack.com/services/T1/B1/abcdefghijklmnop";
        let b = "https://hooks.slack.com/services/T2/B2/abcdefghijklmnop";
        assert!(vault.save(&r, a, "wrong").is_err());
        let first = vault.save(&r, a, "SAVE CONNECTION fixture").unwrap();
        assert_eq!(vault.resolve(&r).unwrap(), a);
        let mut other = r.clone();
        other.destination = "another-channel".into();
        assert!(vault.resolve(&other).is_err());
        assert!(vault.save(&other, b, "SAVE CONNECTION fixture").is_err());
        let second = vault.save(&r, b, "SAVE CONNECTION fixture").unwrap();
        assert_ne!(first.generation, second.generation);
        assert_eq!(vault.resolve(&r).unwrap(), b);
        assert!(backend.get(&first.generation).is_err());
        backend.set(&second.generation, a).unwrap();
        assert!(vault.resolve(&r).is_err());
        backend.set(&second.generation, b).unwrap();
        let metadata = serde_json::to_string(&second).unwrap();
        assert!(!metadata.contains("hooks.slack.com"));
        vault.remove(&r, "REMOVE CONNECTION fixture").unwrap();
        assert!(vault.resolve(&r).is_err());
    }
}
