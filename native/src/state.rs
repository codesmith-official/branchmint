//! Signed, versioned migration state. Never read or reinterpret legacy JS approvals.
use crate::{Result, repository::LIMIT, scan::hash};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::Sha256;
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

/// Explicitly release advisory locks before closing the file. On Unix a forked
/// child can briefly inherit the open file description even with CLOEXEC.
pub(crate) struct FileLease(fs::File);
impl FileLease {
    pub(crate) fn acquire(file: fs::File, busy: &'static str) -> Result<Self> {
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(ErrorKind::WouldBlock, busy).into());
            }
            Err(fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        Ok(Self(file))
    }
}
impl Drop for FileLease {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
type HmacSha256 = Hmac<Sha256>;
pub const SCHEMA: u32 = 2;
pub const SCANS: &str = "scans";
pub const PLANS: &str = "plans";
pub const RECEIPTS: &str = "receipts";
pub const RUNS: &str = "runs";
pub const REPAIR_CANDIDATES: &str = "repair-candidates";
pub const REPAIRS: &str = "repairs";
pub const SETUP_DRAFTS: &str = "setup-drafts";
pub(crate) const LOCAL_NPM_LOOKUPS: &str = "local-npm-lookups-v1";
pub(crate) const MIXED_NPM_INTENTS: &str = "mixed-npm-intents-v1";
pub(crate) const MIXED_NPM_DRAFTS: &str = "mixed-npm-drafts-v1";
pub(crate) const UPGRADE_REVIEWS: &str = "upgrade-reviews-v1";
pub(crate) const UPGRADE_VALIDATIONS: &str = "upgrade-validations-v1";
pub(crate) const UPGRADE_RECEIPTS: &str = "upgrade-receipts-v1";
pub(crate) const UPGRADE_INTENTS: &str = "upgrade-intents-v1";
pub(crate) const UPGRADE_PREPARE_RECEIPTS: &str = "upgrade-prepare-receipts-v1";
pub(crate) const UPGRADE_PREPARED: &str = "upgrade-prepared-v1";
#[cfg(test)]
pub(crate) const COMPOSER_LOCAL_FIXTURE: &str = "composer-local-fixture-v1";
#[cfg(test)]
pub(crate) const COMPOSER_SOURCE_FIXTURE: &str = "composer-source-fixture-v1";
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) const COMPOSER_RUNTIME_REVIEW_FIXTURE: &str = "composer-runtime-review-fixture-v1";
const KINDS: &[&str] = &[
    #[cfg(test)]
    COMPOSER_LOCAL_FIXTURE,
    #[cfg(test)]
    COMPOSER_SOURCE_FIXTURE,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    COMPOSER_RUNTIME_REVIEW_FIXTURE,
    SCANS,
    PLANS,
    RECEIPTS,
    RUNS,
    REPAIR_CANDIDATES,
    REPAIRS,
    SETUP_DRAFTS,
    LOCAL_NPM_LOOKUPS,
    MIXED_NPM_INTENTS,
    MIXED_NPM_DRAFTS,
    UPGRADE_REVIEWS,
    UPGRADE_VALIDATIONS,
    UPGRADE_RECEIPTS,
    UPGRADE_INTENTS,
    UPGRADE_PREPARE_RECEIPTS,
    UPGRADE_PREPARED,
];

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn canonical<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    // serde_json uses sorted map keys without preserve_order. This is a native
    // format, not a promise of byte-level interoperability with the JS v1 format.
    let value: Value = serde_json::to_value(v)?;
    Ok(serde_json::to_vec(&value)?)
}
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if !valid_id(s) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn redirected_state_metadata(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_type().is_symlink() || m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}
fn check_dir(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || redirected_state_metadata(&m) || dunce::canonicalize(dir)? != dir {
        return Err("Unsafe native state directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err("Native state directory must be private".into());
        }
    }
    Ok(())
}
fn mkdir_private(dir: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    check_dir(dir)
}
fn read_regular(path: &Path) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file()
        || redirected_state_metadata(&m)
        || dunce::canonicalize(path)? != path
        || m.len() > LIMIT as u64
    {
        return Err("Unsafe native state file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err("Native state file must be private".into());
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err("Native state file exceeds limit".into());
    }
    Ok(bytes)
}
fn create_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > LIMIT {
        return Err("Native state exceeds limit".into());
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    schema: u32,
    kind: String,
    id: String,
    body: T,
    signature: String,
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
}
impl Store {
    /// Caller must supply an application-owned path under a private user directory.
    /// The new schema is isolated; no legacy files or receipts are accepted.
    pub fn new(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or("Native state parent required")?;
        let name = path.file_name().ok_or("Native state directory required")?;
        let root = dunce::canonicalize(parent)?.join(name);
        mkdir_private(&root)?;
        for kind in KINDS {
            mkdir_private(&root.join(kind))?;
        }
        Ok(Self { root })
    }
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
    fn key(&self) -> Result<Vec<u8>> {
        check_dir(&self.root)?;
        let key_path = self.root.join("native-approval.key");
        if !key_path.try_exists()? {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|_| "Secure random generator failed")?;
            if let Err(e) = create_private(&key_path, &key) {
                // Concurrent initialization may create the key first; never overwrite it.
                if !key_path.try_exists()? {
                    return Err(e);
                }
            }
        }
        let key = read_regular(&key_path)?;
        if key.len() != 32 {
            return Err("Invalid native approval key".into());
        }
        Ok(key)
    }
    fn file(&self, kind: &str, id: &str) -> Result<PathBuf> {
        if !KINDS.contains(&kind) || !valid_id(id) {
            return Err("Invalid native artifact kind or id".into());
        }
        check_dir(&self.root)?;
        let dir = self.root.join(kind);
        check_dir(&dir)?;
        Ok(dir.join(format!("{id}.json")))
    }
    fn id<T: Serialize>(kind: &str, body: &T) -> Result<String> {
        Ok(hash(&canonical(&(SCHEMA, kind, body))?))
    }
    fn mac<T: Serialize>(&self, kind: &str, id: &str, body: &T) -> Result<HmacSha256> {
        let key = self.key()?;
        let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| "Invalid signing key")?;
        mac.update(&canonical(&(SCHEMA, kind, id, body))?);
        Ok(mac)
    }
    /// Same deterministic artifact identity as put; no file creation.
    pub(crate) fn prospective_id<T: Serialize>(kind: &str, body: &T) -> Result<String> {
        if !KINDS.contains(&kind) {
            return Err("Invalid native artifact kind".into());
        }
        Self::id(kind, body)
    }

    /// Only genuine absence is false; corruption/access errors propagate.
    pub(crate) fn artifact_present(&self, kind: &str, id: &str) -> Result<bool> {
        let p = self.file(kind, id)?;
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
            Ok(m) => {
                if !m.is_file()
                    || redirected_state_metadata(&m)
                    || dunce::canonicalize(&p)? != p
                    || m.len() > LIMIT as u64
                {
                    return Err("Unsafe native artifact".into());
                }
                Ok(true)
            }
        }
    }

    pub(crate) fn put<T: Serialize + Clone>(&self, kind: &str, body: &T) -> Result<String> {
        if !KINDS.contains(&kind) {
            return Err("Invalid native artifact kind".into());
        }
        let id = Self::id(kind, body)?;
        let signature = format!("{:x}", self.mac(kind, &id, body)?.finalize().into_bytes());
        let envelope = Envelope {
            schema: SCHEMA,
            kind: kind.into(),
            id: id.clone(),
            body: body.clone(),
            signature,
        };
        let p = self.file(kind, &id)?;
        create_private(&p, &serde_json::to_vec_pretty(&envelope)?)?;
        Ok(id)
    }
    pub(crate) fn artifact_ids(&self, kind: &str) -> Result<Vec<String>> {
        if !KINDS.contains(&kind) {
            return Err("Invalid artifact kind".into());
        }
        check_dir(&self.root)?;
        let dir = self.root.join(kind);
        check_dir(&dir)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json"))
                && valid_id(id)
            {
                ids.push(id.to_owned());
            }
        }
        Ok(ids)
    }
    pub(crate) fn journal_tokens(&self) -> Result<Vec<String>> {
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        match fs::symlink_metadata(&base) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        check_dir(&base)?;
        let mut tokens = Vec::new();
        for entry in fs::read_dir(&base)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(token) = name.to_str().filter(|n| valid_id(n)) {
                check_dir(&entry.path())?;
                match fs::symlink_metadata(entry.path().join("apply-journal")) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                    Ok(_) => {
                        self.journal_dir(token, false)?;
                        tokens.push(token.to_owned());
                    }
                }
            }
        }
        Ok(tokens)
    }
    pub(crate) fn get<T: Serialize + DeserializeOwned>(&self, kind: &str, id: &str) -> Result<T> {
        let path = self.file(kind, id)?;
        let envelope: Envelope<T> = serde_json::from_slice(&read_regular(&path)?)?;
        if envelope.schema != SCHEMA
            || envelope.kind != kind
            || envelope.id != id
            || Self::id(kind, &envelope.body)? != id
        {
            return Err("Native artifact identity mismatch".into());
        }
        let signature =
            hex_to_bytes(&envelope.signature).ok_or("Invalid native artifact signature")?;
        self.mac(kind, id, &envelope.body)?
            .verify_slice(&signature)
            .map_err(|_| "Native artifact signature invalid")?;
        Ok(envelope.body)
    }
}

impl Store {
    pub(crate) fn consume_receipt(&self, id: &str) -> Result<()> {
        let file = self.file(RECEIPTS, id)?;
        read_regular(&file)?;
        let lease = file.with_extension("used");
        create_private(&lease, b"consumed\n")
            .map_err(|_| "Approval already used; create a new receipt to retry".into())
    }
    pub(crate) fn verify_consumed(&self, id: &str) -> Result<()> {
        let path = self.file(RECEIPTS, id)?.with_extension("used");
        if read_regular(&path)? != b"consumed\n" {
            return Err("Approval consumption evidence invalid".into());
        }
        Ok(())
    }
    pub(crate) fn consume_upgrade_receipt(&self, id: &str) -> Result<()> {
        let file = self.file(UPGRADE_RECEIPTS, id)?;
        read_regular(&file)?;
        create_private(&file.with_extension("used"), b"consumed\n")
            .map_err(|_| "Additional approval already used".into())
    }
    /// A missing marker is unconsumed; invalid marker is not missing.
    pub(crate) fn upgrade_receipt_consumed(&self, id: &str) -> Result<bool> {
        let path = self.file(UPGRADE_RECEIPTS, id)?.with_extension("used");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        self.verify_upgrade_consumed(id)?;
        Ok(true)
    }
    pub(crate) fn verify_upgrade_consumed(&self, id: &str) -> Result<()> {
        let path = self.file(UPGRADE_RECEIPTS, id)?.with_extension("used");
        if read_regular(&path)? != b"consumed\n" {
            return Err("Additional approval consumption evidence invalid".into());
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn consume_composer_source_fixture(&self, id: &str) -> Result<()> {
        let path = self.file(COMPOSER_SOURCE_FIXTURE, id)?;
        read_regular(&path)?;
        create_private(&path.with_extension("used"), b"consumed\n")
            .map_err(|_| "Composer source consent already consumed".into())
    }
    #[cfg(test)]
    pub(crate) fn composer_source_fixture_consumed(&self, id: &str) -> Result<bool> {
        let path = self
            .file(COMPOSER_SOURCE_FIXTURE, id)?
            .with_extension("used");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
            Ok(_) => {
                self.verify_composer_source_fixture_consumed(id)?;
                Ok(true)
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn verify_composer_source_fixture_consumed(&self, id: &str) -> Result<()> {
        let path = self
            .file(COMPOSER_SOURCE_FIXTURE, id)?
            .with_extension("used");
        if read_regular(&path)? != b"consumed\n" {
            return Err("Composer source consent consumption missing".into());
        }
        Ok(())
    }
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn consume_composer_runtime_fixture(&self, id: &str) -> Result<()> {
        let path = self.file(COMPOSER_RUNTIME_REVIEW_FIXTURE, id)?;
        read_regular(&path)?;
        create_private(&path.with_extension("used"), b"consumed\n")
            .map_err(|_| "Composer runtime consent already consumed".into())
    }
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn verify_composer_runtime_fixture_consumed(&self, id: &str) -> Result<()> {
        let path = self
            .file(COMPOSER_RUNTIME_REVIEW_FIXTURE, id)?
            .with_extension("used");
        if read_regular(&path)? != b"consumed\n" {
            return Err("Reviewed runtime consent consumption missing".into());
        }
        Ok(())
    }
    pub(crate) fn consume_upgrade_prepare(&self, id: &str) -> Result<()> {
        let file = self.file(UPGRADE_PREPARE_RECEIPTS, id)?;
        read_regular(&file)?;
        create_private(&file.with_extension("used"), b"consumed\n")
            .map_err(|_| "Resolver consent already used".into())
    }
    pub(crate) fn upgrade_prepare_consumed(&self, id: &str) -> Result<bool> {
        let path = self
            .file(UPGRADE_PREPARE_RECEIPTS, id)?
            .with_extension("used");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        self.verify_upgrade_prepare_consumed(id)?;
        Ok(true)
    }
    pub(crate) fn verify_upgrade_prepare_consumed(&self, id: &str) -> Result<()> {
        let path = self
            .file(UPGRADE_PREPARE_RECEIPTS, id)?
            .with_extension("used");
        if read_regular(&path)? != b"consumed\n" {
            return Err("Resolver consent consumption evidence invalid".into());
        }
        Ok(())
    }
    // Dormant source archive state. Only digest-addressed bounded private files,
    // no browser path or user-provided filename. Signed preview authenticates bytes.
    #[cfg(test)]
    pub(crate) fn composer_source_data_directory(&self, id: &str, create: bool) -> Result<PathBuf> {
        if !valid_id(id) {
            return Err("Invalid Composer source preview ID".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("composer-source-data-fixture-v1");
        if create {
            let _lease = self.operation_lease("composer-source-fixture-status", "bundles")?;
            mkdir_private(&base)?;
            if fs::read_dir(&base)?.take(4).count() >= 4 {
                return Err("Composer source fixture quota reached".into());
            }
            let dir = base.join(id);
            if dir.try_exists()? {
                return Err("Composer source preview already persisted".into());
            }
            mkdir_private(&dir)?;
            return Ok(dir);
        }
        check_dir(&base)?;
        let dir = base.join(id);
        check_dir(&dir)?;
        Ok(dir)
    }
    #[cfg(test)]
    pub(crate) fn write_composer_source_blob(
        &self,
        id: &str,
        digest: &str,
        bytes: &[u8],
    ) -> Result<()> {
        if !valid_id(digest) || hash(bytes) != digest {
            return Err("Invalid Composer source blob digest".into());
        }
        let path = self.composer_source_data_directory(id, false)?.join(digest);
        if path.try_exists()? {
            if self.read_composer_source_blob(id, digest)? != bytes {
                return Err("Composer source blob collision".into());
            }
            return Ok(());
        }
        create_private(&path, bytes)
    }
    #[cfg(test)]
    pub(crate) fn read_composer_source_blob(&self, id: &str, digest: &str) -> Result<Vec<u8>> {
        if !valid_id(digest) {
            return Err("Invalid Composer source blob digest".into());
        }
        let bytes = read_regular(&self.composer_source_data_directory(id, false)?.join(digest))?;
        if hash(&bytes) != digest {
            return Err("Persisted Composer source blob tampered".into());
        }
        Ok(bytes)
    }
    pub(crate) fn create_run_directory(&self) -> Result<(String, PathBuf)> {
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        mkdir_private(&base)?;
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| "Secure random generator failed")?;
        let id = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let dir = base.join(&id);
        if dir.try_exists()? {
            return Err("Run identifier collision".into());
        }
        mkdir_private(&dir)?;
        Ok((id, dir))
    }
    fn upgrade_artifact_path(&self, token: &str, name: &str) -> Result<PathBuf> {
        if !valid_id(token)
            || !matches!(
                name,
                "upgrade-manifest.bin" | "upgrade-lock.bin" | "upgrade-proof.json"
            )
        {
            return Err("Invalid additional candidate artifact identity".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        check_dir(&base)?;
        let dir = base.join(token);
        check_dir(&dir)?;
        Ok(dir.join(name))
    }
    pub(crate) fn write_upgrade_artifact(
        &self,
        token: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<()> {
        create_private(&self.upgrade_artifact_path(token, name)?, bytes)
    }
    pub(crate) fn read_upgrade_artifact(&self, token: &str, name: &str) -> Result<Vec<u8>> {
        read_regular(&self.upgrade_artifact_path(token, name)?)
    }
    pub(crate) fn write_run_artifact(&self, token: &str, name: &str, bytes: &[u8]) -> Result<()> {
        if !valid_id(token) || !matches!(name, "package.json" | "package-lock.json") {
            return Err("Invalid run artifact identity".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        check_dir(&base)?;
        let dir = base.join(token);
        check_dir(&dir)?;
        create_private(&dir.join(name), bytes)
    }
    pub(crate) fn read_run_artifact(&self, token: &str, name: &str) -> Result<Vec<u8>> {
        if !valid_id(token) || !matches!(name, "package.json" | "package-lock.json") {
            return Err("Invalid run artifact identity".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        check_dir(&base)?;
        let dir = base.join(token);
        check_dir(&dir)?;
        read_regular(&dir.join(name))
    }
}

impl Store {
    pub(crate) fn journal_exists(&self, token: &str) -> Result<bool> {
        if !valid_id(token) {
            return Err("Invalid run artifact token".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        check_dir(&base)?;
        let run = base.join(token);
        check_dir(&run)?;
        let journal = run.join("apply-journal");
        match fs::symlink_metadata(&journal) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
            Ok(_) => {
                check_dir(&journal)?;
                Ok(true)
            }
        }
    }
    pub(crate) fn journal_dir(&self, token: &str, create: bool) -> Result<PathBuf> {
        if !valid_id(token) {
            return Err("Invalid run artifact token".into());
        }
        check_dir(&self.root)?;
        let base = self.root.join("run-data");
        check_dir(&base)?;
        let run = base.join(token);
        check_dir(&run)?;
        let dir = run.join("apply-journal");
        if create {
            if dir.try_exists()? {
                return Err("Apply journal already exists; inspect or recover first".into());
            }
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            // Existing directories are never accepted here, including interrupted journals.
            builder.create(&dir)?;
        }
        check_dir(&dir)?;
        Ok(dir)
    }
    fn is_backup_name(name: &str) -> bool {
        if matches!(
            name,
            "manifest.before" | "manifest.after" | "lock.before" | "lock.after"
        ) {
            return true;
        }
        let Some((base, suffix)) = name.split_once('.') else {
            return false;
        };
        matches!(
            base,
            "source-0" | "source-1" | "source-2" | "source-3" | "source-4"
        ) && matches!(suffix, "before" | "after")
    }
    pub(crate) fn write_journal_file(&self, token: &str, name: &str, bytes: &[u8]) -> Result<()> {
        if name != "lease" && !Self::is_backup_name(name) {
            return Err("Invalid journal filename".into());
        }
        create_private(&self.journal_dir(token, false)?.join(name), bytes)
    }
    pub(crate) fn read_journal_file(&self, token: &str, name: &str) -> Result<Vec<u8>> {
        if !Self::is_backup_name(name) {
            return Err("Invalid journal filename".into());
        }
        read_regular(&self.journal_dir(token, false)?.join(name))
    }
    pub(crate) fn seal_journal<T: Serialize + Clone>(
        &self,
        token: &str,
        kind: &str,
        body: &T,
    ) -> Result<String> {
        if !matches!(
            kind,
            "journal" | "outcome" | "dirty-stage" | "dirty-recover-pkg" | "dirty-recover-lock"
        ) {
            return Err("Invalid journal record type".into());
        }
        let dir = self.journal_dir(token, false)?;
        let id = Self::id(kind, body)?;
        let signature = format!("{:x}", self.mac(kind, &id, body)?.finalize().into_bytes());
        let contents = serde_json::to_vec_pretty(&Envelope {
            schema: SCHEMA,
            kind: kind.into(),
            id: id.clone(),
            body: body.clone(),
            signature,
        })?;
        let file = dir.join(format!("{kind}.json"));
        let temporary = dir.join(format!(".{kind}-{id}.tmp"));
        if file.try_exists()? {
            return Err("Recovery record already exists".into());
        }
        create_private(&temporary, &contents)?;
        fs::rename(&temporary, &file)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(id)
    }
    pub(crate) fn open_journal<T: Serialize + DeserializeOwned>(
        &self,
        token: &str,
        kind: &str,
    ) -> Result<Option<(String, T)>> {
        if !matches!(
            kind,
            "journal" | "outcome" | "dirty-stage" | "dirty-recover-pkg" | "dirty-recover-lock"
        ) {
            return Err("Invalid journal record type".into());
        }
        let path = self.journal_dir(token, false)?.join(format!("{kind}.json"));
        if !path.try_exists()? {
            return Ok(None);
        }
        let envelope: Envelope<T> = serde_json::from_slice(&read_regular(&path)?)?;
        if envelope.schema != SCHEMA
            || envelope.kind != kind
            || Self::id(kind, &envelope.body)? != envelope.id
        {
            return Err("Recovery record identity mismatch".into());
        }
        let sig = hex_to_bytes(&envelope.signature).ok_or("Invalid journal signature")?;
        self.mac(kind, &envelope.id, &envelope.body)?
            .verify_slice(&sig)
            .map_err(|_| "Recovery record signature invalid")?;
        Ok(Some((envelope.id, envelope.body)))
    }
}

impl Store {
    fn named_paths(&self, kind: &str, name: &str) -> Result<(PathBuf, PathBuf)> {
        if !matches!(
            kind,
            "projects"
                | "settings"
                | "schedulers"
                | "ignores"
                | "outbox"
                | "delivery"
                | "connections"
                | "connection-tests"
                | "policies"
                | "reports"
                | "local-npm-preview-reports"
                | "history"
                | "checkpoints"
                | "upgrade-transactions"
                | "upgrade-portal-intents"
                | "upgrade-portal-candidates"
                | "upgrade-portal-branches"
        ) && !(cfg!(test)
            && matches!(
                kind,
                "composer-source-fixture-status" | "composer-source-fixture-review"
            ))
            || name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("Invalid named state key".into());
        }
        check_dir(&self.root)?;
        let dir = self.root.join(kind);
        mkdir_private(&dir)?;
        Ok((
            dir.join(format!("{name}.json")),
            dir.join(format!("{name}.lock")),
        ))
    }
    fn named_domain(kind: &str, name: &str) -> String {
        format!("named:{kind}:{name}")
    }
    fn named_lock(&self, path: &Path) -> Result<FileLease> {
        if !path.try_exists()?
            && let Err(e) = create_private(path, b"")
            && !path.try_exists()?
        {
            return Err(e);
        }
        // Windows locks are mandatory: reading even an empty held lock file
        // returns ERROR_LOCK_VIOLATION before try_lock can report WouldBlock.
        // The lock file has no data payload. Check its exact regular, private,
        // canonical empty metadata before opening; then classify the real lock.
        let m = fs::symlink_metadata(path)?;
        if !m.is_file()
            || redirected_state_metadata(&m)
            || dunce::canonicalize(path)? != path
            || m.len() != 0
        {
            return Err("Unsafe or nonempty named operation lock".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if m.permissions().mode() & 0o077 != 0 {
                return Err("Named operation lock must be private".into());
            }
        }
        let f = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let opened = f.metadata()?;
        if !opened.is_file() || redirected_state_metadata(&opened) || opened.len() != 0 {
            return Err("Named operation lock changed".into());
        }
        FileLease::acquire(f, "Named state is being updated concurrently")
    }

    pub(crate) fn operation_lease(&self, kind: &str, name: &str) -> Result<FileLease> {
        let (_, path) = self.named_paths(kind, name)?;
        self.named_lock(&path.with_extension("operation"))
    }

    pub(crate) fn named_get<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        name: &str,
    ) -> Result<Option<(String, T)>> {
        let (path, _) = self.named_paths(kind, name)?;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let envelope: Envelope<T> = serde_json::from_slice(&read_regular(&path)?)?;
        let domain = Self::named_domain(kind, name);
        if envelope.schema != SCHEMA
            || envelope.kind != domain
            || Self::id(&domain, &envelope.body)? != envelope.id
        {
            return Err("Named state identity mismatch".into());
        }
        let sig = hex_to_bytes(&envelope.signature).ok_or("Invalid named state signature")?;
        self.mac(&domain, &envelope.id, &envelope.body)?
            .verify_slice(&sig)
            .map_err(|_| "Named state signature invalid")?;
        Ok(Some((envelope.id, envelope.body)))
    }
    pub(crate) fn named_save<T: Serialize + DeserializeOwned + Clone>(
        &self,
        kind: &str,
        name: &str,
        body: &T,
        expected: Option<&str>,
    ) -> Result<String> {
        let (file, lock) = self.named_paths(kind, name)?;
        let _lease = self.named_lock(&lock)?;
        let existing = self.named_get::<T>(kind, name)?;
        if existing.as_ref().map(|(id, _)| id.as_str()) != expected {
            return Err("Named state changed concurrently".into());
        }
        let domain = Self::named_domain(kind, name);
        let id = Self::id(&domain, body)?;
        let signature = format!(
            "{:x}",
            self.mac(&domain, &id, body)?.finalize().into_bytes()
        );
        let envelope = Envelope {
            schema: SCHEMA,
            kind: domain,
            id: id.clone(),
            body: body.clone(),
            signature,
        };
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| "Secure random generator failed")?;
        let token = random
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>();
        let dir = file.parent().ok_or("Invalid named state path")?;
        let temp = dir.join(format!(".{name}-{token}.tmp"));
        create_private(&temp, &serde_json::to_vec_pretty(&envelope)?)?;
        fs::rename(&temp, &file)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(id)
    }
    pub(crate) fn named_list(&self, kind: &str) -> Result<Vec<String>> {
        let (dummy, _) = self.named_paths(kind, "list")?;
        let dir = dummy.parent().ok_or("Invalid named state directory")?;
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let file = entry.file_name();
            if let Some(name) = file.to_str().and_then(|s| s.strip_suffix(".json"))
                && self.named_paths(kind, name).is_ok()
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
    pub(crate) fn named_remove<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        name: &str,
        expected: &str,
    ) -> Result<()> {
        let (file, lock) = self.named_paths(kind, name)?;
        let _lease = self.named_lock(&lock)?;
        if self
            .named_get::<T>(kind, name)?
            .as_ref()
            .map(|(id, _)| id.as_str())
            != Some(expected)
        {
            return Err("Named state changed concurrently".into());
        }
        fs::remove_file(file)?;
        Ok(())
    }
}

impl Store {
    pub(crate) fn secret_tag(
        &self,
        generation: &str,
        recipient: &str,
        secret: &str,
    ) -> Result<String> {
        if !valid_id(generation) || !valid_id(recipient) || secret.is_empty() || secret.len() > 4096
        {
            return Err("Invalid credential binding".into());
        }
        Ok(format!(
            "{:x}",
            self.mac("credential", generation, &(recipient, secret))?
                .finalize()
                .into_bytes()
        ))
    }
    pub(crate) fn verify_secret_tag(
        &self,
        generation: &str,
        recipient: &str,
        secret: &str,
        tag: &str,
    ) -> Result<()> {
        let tag = hex_to_bytes(tag).ok_or("Invalid credential tag")?;
        self.mac("credential", generation, &(recipient, secret))?
            .verify_slice(&tag)
            .map_err(|_| "Credential content or generation mismatch".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn operation_lease_releases_even_with_inherited_description() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(&d.path().join("state")).unwrap();
        let lease = store.operation_lease("schedulers", "sample").unwrap();
        #[cfg(unix)]
        let inherited = lease.0.try_clone().unwrap();
        assert!(store.operation_lease("schedulers", "sample").is_err());
        drop(lease);
        let reacquired = store.operation_lease("schedulers", "sample").unwrap();
        #[cfg(unix)]
        drop(inherited);
        assert!(store.operation_lease("schedulers", "sample").is_err());
        drop(reacquired);
        assert!(store.operation_lease("schedulers", "sample").is_ok());
    }

    #[test]
    fn signature_and_id_reject_tampering() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("state");
        let store = Store::new(&path).unwrap();
        let v = json!({"package":"fixture","target":"1.1.0"});
        let id = store.put(SCANS, &v).unwrap();
        assert_eq!(store.get::<Value>(SCANS, &id).unwrap(), v);
        assert!(store.get::<Value>(PLANS, &id).is_err());
        let p = store.file(SCANS, &id).unwrap();
        let mut raw: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        raw["body"]["target"] = json!("9.9.9");
        fs::write(&p, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(store.get::<Value>(SCANS, &id).is_err());
        assert!(store.get::<Value>(SCANS, "../unsafe").is_err());
        assert!(store.put(SCANS, &v).is_err());
    }
}
