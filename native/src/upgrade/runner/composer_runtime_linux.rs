//! Dormant normal Linux x64 local runtime boundary for PHP + a self-contained PHAR.
//! This test-only module neither enables Composer production nor claims a sandbox
//! or verified publisher. The trusted OS loader/system libs remain a premise.
use super::*;
use crate::{approval::now_ms, scan, state::COMPOSER_RUNTIME_REVIEW_FIXTURE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::PermissionsExt,
    sync::mpsc,
    time::Instant,
};
const PHP_VERSION: &str = "8.4.29";
const COMPOSER_VERSION: &str = "2.11.4";
const ABI: &str = "20240924";
const CI_PHP_VERSION: &str = "8.5.4";
const CI_ABI: &str = "20250925"; // exact upstream PHP 8.5.4 Zend module API
// PHP 8.5 statically loads Zend OPcache; disable its execution/cache features
// explicitly without accepting any other Zend extension.
const CI_OPCACHE_ARGS: [&str; 12] = [
    "-d",
    "opcache.enable=0",
    "-d",
    "opcache.enable_cli=0",
    "-d",
    "opcache.jit=disable",
    "-d",
    "opcache.jit_buffer_size=0",
    "-d",
    "opcache.file_cache=",
    "-d",
    "opcache.preload=",
];
fn exact_system_opcache(profile: &RuntimeProfileIdentity) -> bool {
    profile.php_version == CI_PHP_VERSION
        && profile.php_api_abi == CI_ABI
        && matches!(&profile.loader, LoaderTrust::TrustedSystem)
}
pub(crate) fn ci_phase(phase: &'static str) {
    if crate::composer_update::local_source_provider::ci_guard().is_ok() {
        eprintln!("CI_COMPOSER_PHASE {phase}");
    }
}

const MODE: &str = "linux-reviewed-php-phar-local-v1";
const BOUND_MODE: &str = "linux-reviewed-php-phar-bound-prepare-v1";
// Explicit test-binary scoped selection. Historical strict fixture and every
// non-test binary retain their previous identity, regardless of environment.
thread_local! {static BOUND_RUNTIME_FIXTURE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
pub(super) fn bound_fixture_active() -> bool {
    BOUND_RUNTIME_FIXTURE.with(std::cell::Cell::get)
}
pub(crate) fn with_bound_runtime_fixture<T>(run: impl FnOnce() -> T) -> T {
    assert!(super::composer_fixture::approved());
    assert_eq!(
        env::var("BRANCHMINT_APPROVED_COMPOSER_BOUND_RUNTIME_TEST").as_deref(),
        Ok("1")
    );
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            BOUND_RUNTIME_FIXTURE.with(|v| v.set(false));
        }
    }
    BOUND_RUNTIME_FIXTURE.with(|v| assert!(!v.replace(true)));
    let _reset = Reset;
    run()
}

const AGE_MS: u64 = 30 * 60 * 1000;
const PHAR_CAP: u64 = 32 * 1024 * 1024;
const MODULE_CAP: u64 = 32 * 1024 * 1024;
const MODULE_TOTAL: u64 = 64 * 1024 * 1024;
const EXTENSIONS: [&str; 13] = [
    "ctype",
    "iconv",
    "phar",
    "mbstring",
    "curl",
    "zip",
    "dom",
    "simplexml",
    "xml",
    "xmlreader",
    "xmlwriter",
    "tokenizer",
    "fileinfo",
];
// Built-in PHP modules are bound to the reviewed executable and verified after
// consent. Do not enable arbitrary Zend/debug/FFI/module hooks or global ini.
const BUILTIN_ALLOWLIST: &[&str] = &[
    "core",
    "date",
    "filter",
    "hash",
    "json",
    "libxml",
    "openssl",
    "pcntl",
    "pcre",
    "random",
    "reflection",
    "session",
    "sodium",
    "spl",
    "standard",
    "zlib",
];
const PROBE: &str = r#"echo json_encode(['phpVersion'=>PHP_VERSION,'sapi'=>PHP_SAPI,'iniLoaded'=>php_ini_loaded_file(),'iniScanned'=>php_ini_scanned_files(),'extensionDir'=>ini_get('extension_dir'),'modules'=>get_loaded_extensions(false),'zendModules'=>get_loaded_extensions(true),'opcacheDisabled'=>function_exists('opcache_get_status')&&in_array(ini_get('opcache.enable'),['0',''],true)&&in_array(ini_get('opcache.enable_cli'),['0',''],true)&&ini_get('opcache.jit')==='disable'&&ini_get('opcache.jit_buffer_size')==='0'&&ini_get('opcache.file_cache')===''&&ini_get('opcache.preload')===''&&opcache_get_status(false)===false,'loaderPath'=>getenv('LD_LIBRARY_PATH'),'offlineFlag'=>getenv('COMPOSER_DISABLE_NETWORK'),'ambientClear'=>getenv('PHPRC')===false&&getenv('PHP_INI_SCAN_DIR')===false&&getenv('COMPOSER_AUTH')===false&&getenv('COMPOSER')===false&&getenv('LD_PRELOAD')===false&&getenv('HTTP_PROXY')===false&&getenv('HTTPS_PROXY')===false&&getenv('ALL_PROXY')===false&&getenv('GIT_CONFIG_COUNT')===false&&getenv('http_proxy')===false&&getenv('https_proxy')===false&&getenv('all_proxy')===false],JSON_THROW_ON_ERROR);"#;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewedModule {
    name: String,
    path: PathBuf,
    sha256: String,
    bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
enum LoaderTrust {
    /// Explicit trust in installed host OS loader, system libraries and kernel.
    TrustedSystem,
    /// Only the already approved copied cloud fixture needs a non-system
    /// compatibility library. Not an ordinary production runtime option.
    ApprovedFixtureCompatibility {
        directory: PathBuf,
        library: ReviewedModule,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeProfileIdentity {
    mode: String,
    php_version: String,
    php_api_abi: String,
    extension_dir: PathBuf,
    extensions: Vec<ReviewedModule>,
    loader: LoaderTrust,
    ini_policy: String,
    runtime_args: Vec<String>,
    environment_policy: String,
}
#[derive(Clone, Debug)]
struct Discovery {
    repo: PathBuf,
    php: PathBuf,
    php_version: String,
    php_abi: String,
    phar: PathBuf,
    extension_dir: PathBuf,
    extension_names: Vec<String>,
    fixture_loader: Option<PathBuf>,
}
struct ReviewedRuntime {
    spec: Discovery,
    identity: RuntimeIdentity,
}
fn canonical_file(
    mounts: &super::super::local_runtime_linux::LocalMounts,
    p: &Path,
    repo: &Path,
    cap: u64,
) -> Result<fs::Metadata> {
    if p.starts_with(repo)
        || !p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || mounts.resolve_regular(p)? != p
    {
        return Err("Runtime path must be canonical local regular outside project".into());
    }
    let m = fs::symlink_metadata(p)?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.len() == 0
        || m.len() > cap
        || m.permissions().mode() & 0o6022 != 0
    {
        return Err("Runtime file type, size or permission is unsafe".into());
    }
    Ok(m)
}
fn canonical_dir(
    mounts: &super::super::local_runtime_linux::LocalMounts,
    p: &Path,
    repo: &Path,
) -> Result<()> {
    if !p.is_absolute()
        || p.starts_with(repo)
        || repo.starts_with(p)
        || mounts.resolve_bundle(p)? != p
        || fs::symlink_metadata(p)?.permissions().mode() & 0o022 != 0
    {
        return Err(
            "Runtime directory must be canonical local private-to-owner outside project".into(),
        );
    }
    Ok(())
}
fn elf_x64(p: &Path, executable: bool) -> Result<()> {
    let mut h = [0u8; 64];
    File::open(p)?.read_exact(&mut h)?;
    let kind = u16::from_le_bytes(h[16..18].try_into()?);
    let entry = u64::from_le_bytes(h[24..32].try_into()?);
    if &h[..7] != b"\x7fELF\x02\x01\x01"
        || u16::from_le_bytes(h[18..20].try_into()?) != 62
        || u32::from_le_bytes(h[20..24].try_into()?) != 1
        || if executable {
            !matches!(kind, 2 | 3) || entry == 0
        } else {
            kind != 3
        }
    {
        return Err("Expected Linux x86-64 ELF executable/shared module, not a wrapper".into());
    }
    Ok(())
}
fn self_contained_phar(p: &Path, len: u64) -> Result<()> {
    if p.extension().and_then(|v| v.to_str()) != Some("phar") || len < 80 {
        return Err("Self-contained .phar required; distro wrapper/bootstrap refused".into());
    }
    let mut f = File::open(p)?;
    let mut stub = Vec::new();
    (&mut f).take(len.min(128 * 1024)).read_to_end(&mut stub)?;
    if !(stub.starts_with(b"<?php") || stub.starts_with(b"#!/usr/bin/env php\n<?php"))
        || !stub.windows(18).any(|x| x == b"__HALT_COMPILER();")
    {
        return Err("Composer PHAR stub structure unsupported".into());
    }
    // SHA512 trailer verifies archive self-integrity, not a publisher signature.
    f.seek(SeekFrom::End(-72))?;
    let mut tail = [0u8; 72];
    f.read_exact(&mut tail)?;
    if tail[64..] != [4, 0, 0, 0, b'G', b'B', b'M', b'B'] {
        return Err("Unsupported PHAR SHA512 trailer".into());
    }
    f.seek(SeekFrom::Start(0))?;
    let mut h = Sha512::new();
    let mut left = len - 72;
    let mut b = [0u8; 65536];
    while left > 0 {
        let n = left.min(b.len() as u64) as usize;
        f.read_exact(&mut b[..n])?;
        h.update(&b[..n]);
        left -= n as u64;
    }
    if h.finalize()[..] != tail[..64] {
        return Err("Self-contained PHAR bytes fail local SHA512 integrity".into());
    }
    Ok(())
}
fn reviewed_module(
    mounts: &super::super::local_runtime_linux::LocalMounts,
    repo: &Path,
    name: &str,
    path: PathBuf,
) -> Result<ReviewedModule> {
    let m = canonical_file(mounts, &path, repo, MODULE_CAP)?;
    elf_x64(&path, false)?;
    Ok(ReviewedModule {
        name: name.into(),
        sha256: fingerprint_file(&path)?,
        path,
        bytes: m.len(),
    })
}
impl Discovery {
    fn normal(
        repo: PathBuf,
        php: PathBuf,
        phar: PathBuf,
        extension_dir: PathBuf,
        extension_names: Vec<String>,
    ) -> Self {
        Self {
            repo,
            php,
            php_version: PHP_VERSION.into(),
            php_abi: ABI.into(),
            phar,
            extension_dir,
            extension_names,
            fixture_loader: None,
        }
    }
    fn fixture(repo: PathBuf) -> Result<Self> {
        if !super::composer_fixture::approved() {
            return Err("Explicit approved synthetic PHP fixture only".into());
        }
        let root = PathBuf::from(
            env::var_os("BRANCHMINT_SYNTHETIC_COMPOSER_FIXTURE_ROOT")
                .ok_or("Missing reviewed fixture root")?,
        );
        let php = root.join("root/usr/bin/php8.4");
        let phar = root.join("downloads/composer-2.11.4.phar");
        let ext = root.join("root/usr/lib/php").join(ABI);
        if fingerprint_file(&php)?
            != "408b7c9a9d97e8c4cf18aa9e03e10f1e17e9bf3a1d3833c68b22731f9a5d5526"
            || fingerprint_file(&phar)?
                != "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de"
        {
            return Err("Approved synthetic PHP/PHAR bytes changed".into());
        }
        Ok(Self {
            repo,
            php,
            php_version: PHP_VERSION.into(),
            php_abi: ABI.into(),
            phar,
            extension_dir: ext,
            extension_names: EXTENSIONS.iter().map(|x| (*x).into()).collect(),
            fixture_loader: Some(root.join("root/usr/lib/x86_64-linux-gnu")),
        })
    }
    fn system_ci(repo: PathBuf) -> Result<Self> {
        crate::composer_update::local_source_provider::ci_guard()?;
        if !super::composer_fixture::approved() {
            return Err("Exact approved normal CI fixture only".into());
        }
        let root = PathBuf::from(
            env::var_os("BRANCHMINT_SYNTHETIC_COMPOSER_FIXTURE_ROOT")
                .ok_or("Missing normal CI root")?,
        );
        let phar = root.join("downloads/composer-2.11.4.phar");
        if fingerprint_file(&phar)?
            != "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de"
        {
            return Err("Official exact Composer PHAR bytes differ".into());
        }
        Ok(Self {
            repo,
            php: PathBuf::from("/usr/bin/php8.5"),
            php_version: CI_PHP_VERSION.into(),
            php_abi: CI_ABI.into(),
            phar,
            extension_dir: PathBuf::from("/usr/lib/php").join(CI_ABI),
            extension_names: EXTENSIONS.iter().map(|x| (*x).into()).collect(),
            fixture_loader: None,
        })
    }
    fn review(&self) -> Result<ReviewedRuntime> {
        let mounts = super::super::local_runtime_linux::LocalMounts::load()?;
        if mounts.resolve_bundle(&self.repo)? != self.repo {
            return Err("Canonical local project required".into());
        }
        if !matches!(
            self.php.file_name().and_then(|s| s.to_str()),
            Some("php" | "php8.4" | "php8.5")
        ) {
            return Err("Exact native PHP CLI path required".into());
        }
        let php = canonical_file(&mounts, &self.php, &self.repo, 32 * 1024 * 1024)?;
        if php.permissions().mode() & 0o111 == 0 {
            return Err("PHP CLI is not executable".into());
        }
        elf_x64(&self.php, true)?;
        let phar = canonical_file(&mounts, &self.phar, &self.repo, PHAR_CAP)?;
        self_contained_phar(&self.phar, phar.len())?;
        if !((self.php_version == PHP_VERSION && self.php_abi == ABI)
            || (self.php_version == CI_PHP_VERSION
                && self.php_abi == CI_ABI
                && self.php == Path::new("/usr/bin/php8.5")
                && self.fixture_loader.is_none()
                && crate::composer_update::local_source_provider::ci_guard().is_ok()))
        {
            return Err("Unqualified exact PHP/ABI combination".into());
        }
        if self.extension_dir.file_name().and_then(|s| s.to_str()) != Some(self.php_abi.as_str()) {
            return Err("Unsupported explicit PHP extension ABI directory".into());
        }
        canonical_dir(&mounts, &self.extension_dir, &self.repo)?;
        let wanted: BTreeSet<_> = self.extension_names.iter().map(String::as_str).collect();
        if wanted.is_empty()
            || wanted.len() != self.extension_names.len()
            || wanted.len() > EXTENSIONS.len()
            || wanted.iter().any(|n| !EXTENSIONS.contains(n))
        {
            return Err("Unknown, duplicate or unsupported PHP extension selection".into());
        }
        let mut extensions = Vec::new();
        let mut bytes = 0u64;
        for name in EXTENSIONS.iter().filter(|n| wanted.contains(**n)) {
            let module = reviewed_module(
                &mounts,
                &self.repo,
                name,
                self.extension_dir.join(format!("{name}.so")),
            )?;
            bytes = bytes
                .checked_add(module.bytes)
                .ok_or("PHP module byte overflow")?;
            if bytes > MODULE_TOTAL {
                return Err("PHP module bundle exceeds limit".into());
            }
            extensions.push(module);
        }
        let loader = if let Some(dir) = self.fixture_loader.as_ref() {
            let exact = Self::fixture(self.repo.clone())?;
            if exact.fixture_loader.as_ref() != Some(dir)
                || exact.php != self.php
                || exact.phar != self.phar
                || exact.extension_dir != self.extension_dir
                || exact.extension_names != self.extension_names
            {
                return Err(
                    "Non-production compatibility loader allowed only for exact approved fixture"
                        .into(),
                );
            }
            canonical_dir(&mounts, dir, &self.repo)?;
            let entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
            if entries.len() != 1 || entries[0].file_name() != "libargon2.so.1" {
                return Err(
                    "Approved fixture loader directory changed or contains additional libraries"
                        .into(),
                );
            }
            let library = reviewed_module(
                &mounts,
                &self.repo,
                "libargon2.so.1",
                dir.join("libargon2.so.1"),
            )?;
            LoaderTrust::ApprovedFixtureCompatibility {
                directory: dir.clone(),
                library,
            }
        } else {
            LoaderTrust::TrustedSystem
        };
        let mut args = vec![
            "-n".into(),
            "-d".into(),
            format!(
                "extension_dir={}",
                self.extension_dir
                    .to_str()
                    .ok_or("Non-UTF8 extension path")?
            ),
        ];
        let system_opcache = self.php_version == CI_PHP_VERSION
            && self.php_abi == CI_ABI
            && matches!(&loader, LoaderTrust::TrustedSystem);
        if system_opcache {
            args.extend(CI_OPCACHE_ARGS.iter().map(|x| (*x).to_owned()));
        }
        for e in &extensions {
            args.extend([
                "-d".into(),
                format!(
                    "extension={}",
                    e.path.to_str().ok_or("Non-UTF8 module path")?
                ),
            ]);
        }
        let profile=RuntimeProfileIdentity{mode:MODE.into(),php_version:self.php_version.clone(),php_api_abi:self.php_abi.clone(),extension_dir:self.extension_dir.clone(),extensions,loader,ini_policy:if system_opcache {"php -n; no global ini or scanned files; explicit approved extensions; mandatory built-in Zend OPcache disabled"}else{"php -n; no global ini or scanned files; explicit approved extensions only"}.into(),runtime_args:args,environment_policy:"env_clear; private empty PATH/HOME/COMPOSER_HOME/cache/temp; no auth/proxy/ambient ini or ambient loader env; fixture-only explicit reviewed compatibility; Composer offline configuration, not OS sandbox".into()};
        let count = profile.extensions.len()
            + usize::from(matches!(
                profile.loader,
                LoaderTrust::ApprovedFixtureCompatibility { .. }
            ));
        let identity = RuntimeIdentity {
            adapter: Adapter::ComposerRoot,
            expected_version: COMPOSER_VERSION.into(),
            executable: self.php.clone(),
            executable_sha256: fingerprint_file(&self.php)?,
            entry: Some(self.phar.clone()),
            entry_sha256: Some(fingerprint_file(&self.phar)?),
            bundle_root: Some(self.extension_dir.clone()),
            bundle_sha256: Some(scan::hash(&serde_json::to_vec(&profile)?)),
            bundle_files: count,
            composer_runtime: Some(profile),
        };
        Ok(ReviewedRuntime {
            spec: self.clone(),
            identity,
        })
    }
}
fn review_bound_fixture(plan: &Intent) -> Result<ReviewedRuntime> {
    if !bound_fixture_active() || plan.target.adapter != Adapter::ComposerRoot {
        return Err("Exact dormant reviewed Composer runtime fixture only".into());
    }
    // Existing fixture's exact PSR scope + fixed approved PHP/PHAR checks are
    // read-only; never discover a user runtime or run commands here.
    let direct_ci = crate::composer_update::local_source_provider::ci_guard().is_ok();
    if direct_ci {
        super::composer_fixture::exact_scope(plan)?;
    } else {
        super::composer_fixture::discover(plan)?;
    }
    let (scope, m, l) = snapshot(&plan.scope.repo, &plan.scope.branch, &plan.target)?;
    if scope != plan.scope || pair(&m, &l) != plan.source {
        return Err("Exact Composer runtime preview source changed".into());
    }
    if direct_ci {
        Discovery::system_ci(plan.scope.repo.clone())?.review()
    } else {
        Discovery::fixture(plan.scope.repo.clone())?.review()
    }
}
pub(super) fn preview_bound_identity(plan: &Intent) -> Result<RuntimeIdentity> {
    Ok(review_bound_fixture(plan)?.identity)
}
impl RuntimeProfileIdentity {
    pub(crate) fn php_version(&self) -> &str {
        &self.php_version
    }
}
impl ReviewedRuntime {
    fn verify_current(&self) -> Result<()> {
        if self.spec.review()?.identity != self.identity {
            return Err("Reviewed PHP/PHAR/modules/config changed; review again".into());
        }
        Ok(())
    }
    fn profile(&self) -> &RuntimeProfileIdentity {
        self.identity
            .composer_runtime
            .as_ref()
            .expect("typed Composer identity")
    }
    fn confirm_phrase(&self) -> Result<String> {
        Ok(format!(
            "TRUST COMPOSER RUNTIME {}",
            &self.identity.fingerprint()?[..12]
        ))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Consent {
    mode: String,
    repo: PathBuf,
    identity: RuntimeIdentity,
    fingerprint: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    nonce_sha256: String,
}
fn approve(store: &Store, rt: &ReviewedRuntime, phrase: &str) -> Result<String> {
    rt.verify_current()?;
    if phrase != rt.confirm_phrase()? {
        return Err("Explicit exact local PHP/PHAR/runtime review required".into());
    }
    let now = now_ms()?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| "Runtime consent nonce unavailable")?;
    store.put(
        COMPOSER_RUNTIME_REVIEW_FIXTURE,
        &Consent {
            mode: MODE.into(),
            repo: rt.spec.repo.clone(),
            identity: rt.identity.clone(),
            fingerprint: rt.identity.fingerprint()?,
            issued_at_ms: now,
            expires_at_ms: now
                .checked_add(AGE_MS)
                .ok_or("Runtime consent expiry overflow")?,
            nonce_sha256: scan::hash(&nonce),
        },
    )
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProbeObservation {
    php_version: String,
    sapi: String,
    ini_loaded: serde_json::Value,
    ini_scanned: serde_json::Value,
    extension_dir: String,
    modules: Vec<String>,
    zend_modules: Vec<String>,
    opcache_disabled: bool,
    loader_path: serde_json::Value,
    offline_flag: String,
    ambient_clear: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifiedObservation {
    mode: String,
    consent_id: String,
    runtime_fingerprint: String,
    base_modules: BTreeSet<String>,
    loaded_modules: BTreeSet<String>,
    php_version: String,
    composer_version: String,
    environment_verified: bool,
    #[serde(default)]
    opcache_disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intent_binding: Option<intent::IntentBinding>,
}
enum RuntimeAuthorization {
    StandaloneFixture,
    // Owning this nonclone consumed preparation keeps the existing project
    // lease and prevents constructing a second native execution capability.
    BoundPrepare(Box<intent::ConsumedPreparation>),
}
struct VerifiedRuntime {
    reviewed: ReviewedRuntime,
    job: PathBuf,
    environment: BTreeMap<OsString, OsString>,
    observation_id: String,
    observation: VerifiedObservation,
    authorization: RuntimeAuthorization,
}
const OFFLINE_CONFIG:&[u8]=br#"{"config":{"secure-http":true,"cache-read-only":true,"allow-plugins":false,"notify-on-install":false,"preferred-install":"dist"},"repositories":{"packagist.org":false}}"#;
fn verify_home_exact(e: &BTreeMap<OsString, OsString>, config: &[u8]) -> Result<()> {
    let home = PathBuf::from(
        e.get(&OsString::from("COMPOSER_HOME"))
            .ok_or("Missing private Composer home")?,
    );
    for (name, bytes) in [("config.json", config), ("composer.json", b"{}" as &[u8])] {
        let path = home.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() != bytes.len() as u64
            || fs::read(&path)? != bytes
        {
            return Err("Controlled Composer home config changed".into());
        }
    }
    for name in ["auth.json", "vendor", "composer.lock"] {
        match fs::symlink_metadata(home.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("Unexpected Composer global config/auth/plugin state".into()),
        }
    }
    Ok(())
}
fn controlled_env(rt: &ReviewedRuntime, job: &Path) -> Result<BTreeMap<OsString, OsString>> {
    let mut e = BTreeMap::new();
    for name in ["home", "cache", "tmp", "bin"] {
        fs::create_dir(job.join(name))?;
    }
    let home = job.join("home");
    let cache = job.join("cache");
    let tmp = job.join("tmp");
    fs::write(home.join("config.json"), OFFLINE_CONFIG)?;
    fs::write(home.join("composer.json"), b"{}")?;
    for k in ["HOME", "COMPOSER_HOME"] {
        e.insert(k.into(), home.as_os_str().to_owned());
    }
    e.insert("COMPOSER_CACHE_DIR".into(), cache.into_os_string());
    for k in ["TMP", "TMPDIR", "TEMP"] {
        e.insert(k.into(), tmp.as_os_str().to_owned());
    }
    e.insert("PATH".into(), job.join("bin").into_os_string());
    for (k, v) in [
        ("COMPOSER_DISABLE_NETWORK", "1"),
        ("COMPOSER_NO_INTERACTION", "1"),
        ("CI", "true"),
        ("DO_NOT_TRACK", "1"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ] {
        e.insert(k.into(), v.into());
    }
    if let LoaderTrust::ApprovedFixtureCompatibility { directory, .. } = &rt.profile().loader {
        e.insert("LD_LIBRARY_PATH".into(), directory.as_os_str().to_owned());
    }
    Ok(e)
}
/// Scoped direct child timeout and bounded concurrent output. There is no claim
/// of hard process-tree kill or OS egress confinement; a hostile trusted runtime
/// could spawn escaping descendants. Never wait indefinitely for inherited pipes.
fn command(
    rt: &ReviewedRuntime,
    cwd: &Path,
    e: &BTreeMap<OsString, OsString>,
    args: &[String],
    limit: Duration,
) -> Result<Vec<u8>> {
    command_exact(rt, cwd, e, args, limit, OFFLINE_CONFIG, false)
}
fn command_exact(
    rt: &ReviewedRuntime,
    cwd: &Path,
    e: &BTreeMap<OsString, OsString>,
    args: &[String],
    limit: Duration,
    config: &[u8],
    fixture_local: bool,
) -> Result<Vec<u8>> {
    rt.verify_current()?;
    verify_home_exact(e, config)?;
    let deadline = Instant::now() + limit;
    let mut child = Command::new(&rt.identity.executable)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(e)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("Missing bounded stdout")?;
    let stderr = child.stderr.take().ok_or("Missing bounded stderr")?;
    let (tx, rx) = mpsc::channel();
    let out = tx.clone();
    thread::spawn(move || {
        let _ = out.send((false, repository::bounded(stdout, IO_LIMIT)));
    });
    thread::spawn(move || {
        let _ = tx.send((true, repository::bounded(stderr, IO_LIMIT)));
    });
    let status = match child.wait_timeout(limit)? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(
                "Reviewed PHP direct child exceeded time limit; descendants are not OS-confined"
                    .into(),
            );
        }
    };
    let mut result = None;
    let mut diagnostic = None;
    for _ in 0..2 {
        let (err, bytes) = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(
                |_| "Reviewed PHP bounded output did not finish; possible inherited child pipe",
            )?;
        if err {
            diagnostic = Some(bytes?);
        } else {
            result = Some(bytes?);
        }
    }
    rt.verify_current()?;
    verify_home_exact(e, config)?;
    // PHP startup warnings indicate extension/config/loader drift. Never expose
    // raw stderr/credentials/project paths; fail with a safe categorized reason.
    let diagnostics = diagnostic.ok_or("Missing PHP diagnostics")?;
    if !status.success()
        || !(known_information(rt, args, &diagnostics)?
            || (fixture_local && known_local_fixture_information(args, &diagnostics)?))
    {
        ci_phase("php_command_nonzero_or_unexpected_diagnostics");
        return Err("Reviewed PHP command failed or emitted unexpected diagnostics".into());
    }
    result.ok_or_else(|| "Missing reviewed PHP stdout".into())
}
/// Composer sends these exact success/information lines to stderr even on a
/// successful native command. Reject every unknown warning/startup diagnostic.
fn known_information(rt: &ReviewedRuntime, args: &[String], diagnostics: &[u8]) -> Result<bool> {
    if diagnostics.is_empty() {
        return Ok(true);
    }
    let text = std::str::from_utf8(diagnostics)?;
    if args.iter().any(|a| a == "-r") {
        return Ok(false);
    }
    let lines = text.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>();
    if args.iter().any(|a| a == "--version") {
        let version = format!(
            "PHP version {} ({})",
            rt.profile().php_version,
            rt.identity.executable.display()
        );
        return Ok(lines
            == [
                version.as_str(),
                r#"Run the "diagnose" command to get more detailed diagnostics output."#,
            ]);
    }
    if args.iter().any(|a| a == "validate") {
        return Ok(lines == ["./composer.json is valid"]);
    }
    if args.iter().any(|a| a == "check-platform-reqs") {
        return Ok(lines == ["Checking platform requirements using the lock file"]);
    }
    Ok(false)
}
// Test-only exact known synthetic command diagnostics. Unknown PHP warnings and
// arbitrary package/provider messages remain rejected, never sent to browser.
fn known_local_fixture_information(args: &[String], diagnostics: &[u8]) -> Result<bool> {
    let lines = std::str::from_utf8(diagnostics)?
        .lines()
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>();
    if args.iter().any(|a| a == "require") {
        return Ok(lines == ["./composer.json has been updated"]);
    }
    if args.iter().any(|a| a == "update") {
        return Ok(lines
            == [
                "Loading composer repositories with package information",
                "Updating dependencies",
                "Lock file operations: 0 installs, 1 update, 0 removals",
                "  - Upgrading psr/log (3.0.0 => 3.0.2)",
                "Writing lock file",
            ]);
    }
    if args.iter().any(|a| a == "install") {
        let mut expected = vec![
            "Installing dependencies from lock file (including require-dev)",
            "Verifying lock file contents can be installed on current platform.",
            "Package operations: 2 installs, 0 updates, 0 removals",
            // Exact expected warning with controlled empty PATH. Only this
            // synthetic fixture uses verified DOS ZIP entries mapped 0644/0755;
            // installed file proof below rejects all executable bits.
            "As there is no 'unzip' nor '7z' command installed zip files are being unpacked using the PHP zip extension.",
            "This may cause invalid reports of corrupted archives. Besides, any UNIX permissions (e.g. executable) defined in the archives will be lost.",
            "Installing 'unzip' or '7z' (21.01+) may remediate them.",
            "  - Installing psr/container (2.0.2): Extracting archive",
        ];
        for log in [
            "  - Installing psr/log (3.0.0): Extracting archive",
            "  - Installing psr/log (3.0.2): Extracting archive",
        ] {
            expected.push(log);
            expected.push("Generating autoload files");
            if lines == expected {
                return Ok(true);
            }
            expected.truncate(7);
        }
    }
    Ok(false)
}
fn module_names(v: &[String], php85_system: bool) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for name in v {
        let canonical = if php85_system && name == "Zend OPcache" {
            "zend_opcache".to_owned()
        } else {
            if name.is_empty()
                || name.len() > 64
                || name.eq_ignore_ascii_case("zend_opcache")
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err("Unknown PHP module observation".into());
            }
            name.to_ascii_lowercase()
        };
        if !names.insert(canonical) {
            return Err("Duplicate PHP module observation".into());
        }
    }
    Ok(names)
}
fn exact_zend_policy(
    php85_system: bool,
    names: &BTreeSet<String>,
    zend: &[String],
    disabled: bool,
) -> bool {
    if php85_system {
        zend == ["Zend OPcache"] && names.contains("zend_opcache") && disabled
    } else {
        zend.is_empty() && !names.contains("zend_opcache") && !disabled
    }
}
fn allowed_builtin(php85_system: bool, name: &str) -> bool {
    // PHP 8.5.4 builds the exact lexbor parser companion statically; uri
    // explicitly depends on it in upstream ext/uri/config.m4. No arbitrary
    // extension or copied 8.4 fixture is qualified by this exception.
    BUILTIN_ALLOWLIST.contains(&name)
        || (php85_system && matches!(name, "uri" | "lexbor" | "zend_opcache"))
}
fn required_builtin_companions(php85_system: bool, names: &BTreeSet<String>) -> bool {
    !php85_system || names.contains("uri") && names.contains("lexbor")
}
fn rejected_builtin_names(php85_system: bool, names: &BTreeSet<String>) -> Vec<&str> {
    names
        .iter()
        .map(String::as_str)
        .filter(|name| !allowed_builtin(php85_system, name))
        .collect()
}
fn probe(
    rt: &ReviewedRuntime,
    cwd: &Path,
    e: &BTreeMap<OsString, OsString>,
    extensions: bool,
) -> Result<(ProbeObservation, BTreeSet<String>)> {
    let php85_system = exact_system_opcache(rt.profile());
    let base_len = 3 + if php85_system {
        CI_OPCACHE_ARGS.len()
    } else {
        0
    };
    let mut args = if extensions {
        rt.profile().runtime_args.clone()
    } else {
        rt.profile()
            .runtime_args
            .get(..base_len)
            .ok_or("Missing reviewed PHP base arguments")?
            .to_vec()
    };
    args.extend(["-r".into(), PROBE.into()]);
    let value: ProbeObservation =
        serde_json::from_slice(&command(rt, cwd, e, &args, Duration::from_secs(10))?)?;
    let expected_loader = match &rt.profile().loader {
        LoaderTrust::TrustedSystem => serde_json::Value::Bool(false),
        LoaderTrust::ApprovedFixtureCompatibility { directory, .. } => serde_json::json!(directory),
    };
    if value.php_version != rt.profile().php_version
        || value.sapi != "cli"
        || value.ini_loaded != serde_json::Value::Bool(false)
        || value.ini_scanned != serde_json::Value::Bool(false)
        || value.extension_dir
            != rt
                .profile()
                .extension_dir
                .to_str()
                .ok_or("Non-UTF8 extension directory")?
        || value.loader_path != expected_loader
        || value.offline_flag != "1"
        || !value.ambient_clear
    {
        ci_phase("php_probe_version_cli_ini_environment_mismatch");
        return Err("Reviewed PHP version/CLI/ini/module/environment observation differs".into());
    }
    let names = module_names(&value.modules, php85_system).map_err(|e| {
        ci_phase("php_probe_unknown_or_duplicate_module");
        e
    })?;
    if !exact_zend_policy(
        php85_system,
        &names,
        &value.zend_modules,
        value.opcache_disabled,
    ) {
        ci_phase("php_probe_zend_or_opcache_policy_mismatch");
        return Err("Exact reviewed Zend OPcache module/disabled policy differs".into());
    }
    Ok((value, names))
}
fn consume_and_verify(
    store: &Store,
    rt: ReviewedRuntime,
    receipt: &str,
    job: &Path,
) -> Result<VerifiedRuntime> {
    let consent: Consent = store.get(COMPOSER_RUNTIME_REVIEW_FIXTURE, receipt)?;
    rt.verify_current()?;
    if consent.mode != MODE
        || consent.repo != rt.spec.repo
        || consent.identity != rt.identity
        || consent.fingerprint != rt.identity.fingerprint()?
        || consent.expires_at_ms.checked_sub(consent.issued_at_ms) != Some(AGE_MS)
        || !(consent.issued_at_ms..consent.expires_at_ms).contains(&now_ms()?)
    {
        return Err("Stale or mismatched exact reviewed runtime receipt".into());
    }
    verify_job(&rt, job)?;
    store.consume_composer_runtime_fixture(receipt)?;
    observe_after_consumption(
        store,
        rt,
        receipt,
        job,
        RuntimeAuthorization::StandaloneFixture,
    )
}
fn verify_job(rt: &ReviewedRuntime, job: &Path) -> Result<()> {
    let mounts = super::super::local_runtime_linux::LocalMounts::load()?;
    if mounts.resolve_bundle(job)? != job
        || job.starts_with(&rt.spec.repo)
        || rt.spec.repo.starts_with(job)
        || !fs::read_dir(job)?.next().is_none()
    {
        return Err("Empty isolated local runtime job required".into());
    }
    Ok(())
}
/// Existing signed PrepareReceipt (not a second runtime consent) is the sole
/// execution authority here. Validate file-only identity and scope before
/// consumption; verify consumed receipt/binding again before first command.
fn consume_bound_prepare(store: &Store, receipt_id: &str, job: &Path) -> Result<VerifiedRuntime> {
    if !bound_fixture_active() {
        return Err("Dormant bound runtime fixture is not selected".into());
    }
    let signed: intent::PrepareReceipt =
        store.get(crate::state::UPGRADE_PREPARE_RECEIPTS, receipt_id)?;
    let plan = intent::fresh(store, &signed.intent_id, true)?;
    let rt = review_bound_fixture(&plan)?;
    if signed.runtime_identity.as_ref() != Some(&rt.identity)
        || !signed.trusted_checks
        || signed.project != plan.project
        || signed.expires_at_ms != plan.expires_at_ms
        || !(signed.issued_at_ms..signed.expires_at_ms).contains(&now_ms()?)
    {
        return Err(
            "Existing signed prepare receipt lacks exact reviewed Composer runtime/check consent"
                .into(),
        );
    }
    verify_job(&rt, job)?;
    let consumed = intent::consume_prepare(store, receipt_id)?;
    if consumed.intent != plan
        || consumed.receipt != signed
        || consumed.binding.receipt_id != receipt_id
        || consumed.binding.intent_id != signed.intent_id
        || consumed.binding.project != plan.project
    {
        return Err("Consumed prepare scope changed".into());
    }
    intent::verify_consumed(store, &consumed.binding)?;
    intent::require_runtime_binding(
        store,
        &consumed.binding,
        &rt.identity.fingerprint()?,
        &rt.identity.expected_version,
    )?;
    rt.verify_current()?;
    observe_after_consumption(
        store,
        rt,
        receipt_id,
        job,
        RuntimeAuthorization::BoundPrepare(Box::new(consumed)),
    )
}
fn observe_after_consumption(
    store: &Store,
    rt: ReviewedRuntime,
    receipt: &str,
    job: &Path,
    authorization: RuntimeAuthorization,
) -> Result<VerifiedRuntime> {
    let e = controlled_env(&rt, job)?;
    let php85_system = exact_system_opcache(rt.profile());
    ci_phase("php_base_probe_start");
    let (base_probe, base) = probe(&rt, job, &e, false)?;
    let rejected = rejected_builtin_names(php85_system, &base);
    if !rejected.is_empty() {
        ci_phase("php_builtin_allowlist_rejected");
        // Only the already-consumed exact public CI synthetic probe reaches
        // this diagnostic. Names passed module_names' bounded ASCII validation;
        // no raw PHP process output, paths, environment or credentials.
        if crate::composer_update::local_source_provider::ci_guard().is_ok() {
            eprintln!(
                "CI_COMPOSER_UNREVIEWED_BUILTINS count={} names={}",
                rejected.len(),
                rejected
                    .iter()
                    .take(32)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        return Err(
            "Unexpected built-in PHP module; explicit runtime review cannot qualify this build"
                .into(),
        );
    }
    if !required_builtin_companions(php85_system, &base) {
        ci_phase("php_exact_uri_lexbor_builtin_pair_missing");
        return Err("Exact PHP 8.5.4 URI/Lexbor static companion pair missing".into());
    }
    ci_phase("php_base_probe_ok");
    ci_phase("php_explicit_modules_probe_start");
    let (loaded_probe, loaded) = probe(&rt, job, &e, true)?;
    let dynamic: BTreeSet<_> = rt
        .profile()
        .extensions
        .iter()
        .map(|m| m.name.clone())
        .collect();
    if !base.is_disjoint(&dynamic)
        || loaded != base.union(&dynamic).cloned().collect()
        || !loaded.contains("phar")
        || !loaded.contains("zip")
        || !loaded.contains("json")
        || !loaded.contains("openssl")
        || !(loaded.contains("iconv") || loaded.contains("mbstring"))
    {
        ci_phase("php_explicit_modules_inventory_mismatch");
        return Err("Actual loaded PHP module set differs from explicit reviewed inventory".into());
    }
    ci_phase("php_explicit_modules_probe_ok");
    let mut args = rt.profile().runtime_args.clone();
    args.push(
        rt.identity
            .entry
            .as_ref()
            .ok_or("Missing PHAR")?
            .to_str()
            .ok_or("Non-UTF8 PHAR")?
            .into(),
    );
    args.extend([
        "--version".into(),
        "--no-plugins".into(),
        "--no-scripts".into(),
        "--no-interaction".into(),
    ]);
    ci_phase("composer_version_start");
    let result = String::from_utf8(command(&rt, job, &e, &args, Duration::from_secs(15))?)?;
    if !result
        .lines()
        .any(|l| l.starts_with(&format!("Composer version {COMPOSER_VERSION} ")))
    {
        return Err("Exact approved Composer PHAR version did not match".into());
    }
    ci_phase("composer_version_ok");
    let (mode, intent_binding) = match &authorization {
        RuntimeAuthorization::StandaloneFixture => (MODE, None),
        RuntimeAuthorization::BoundPrepare(c) => (BOUND_MODE, Some(c.binding.clone())),
    };
    let observation = VerifiedObservation {
        mode: mode.into(),
        consent_id: receipt.into(),
        runtime_fingerprint: rt.identity.fingerprint()?,
        base_modules: base,
        loaded_modules: loaded,
        php_version: rt.profile().php_version.clone(),
        composer_version: COMPOSER_VERSION.into(),
        environment_verified: true,
        opcache_disabled: base_probe.opcache_disabled && loaded_probe.opcache_disabled,
        intent_binding,
    };
    let observation_id = store.put(COMPOSER_RUNTIME_REVIEW_FIXTURE, &observation)?;
    Ok(VerifiedRuntime {
        reviewed: rt,
        job: job.into(),
        environment: e,
        observation_id,
        observation,
        authorization,
    })
}
/// Runtime observation evidence only (not full candidate/package validation).
/// Historic signed binding is read without runtime, current worktree or expiry;
/// a future clean transaction/recovery may use it without invoking commands.
fn verify_bound_observation(
    store: &Store,
    observation_id: &str,
    binding: &intent::IntentBinding,
    fingerprint: &str,
) -> Result<VerifiedObservation> {
    let observation: VerifiedObservation =
        store.get(COMPOSER_RUNTIME_REVIEW_FIXTURE, observation_id)?;
    let receipt: intent::PrepareReceipt =
        store.get(crate::state::UPGRADE_PREPARE_RECEIPTS, &binding.receipt_id)?;
    let runtime = receipt
        .runtime_identity
        .as_ref()
        .and_then(|r| r.composer_runtime.as_ref())
        .ok_or("Missing reviewed typed runtime identity")?;
    if !((runtime.php_version == PHP_VERSION && runtime.php_api_abi == ABI)
        || (runtime.php_version == CI_PHP_VERSION
            && runtime.php_api_abi == CI_ABI
            && matches!(&runtime.loader, LoaderTrust::TrustedSystem)))
    {
        return Err("Historic exact PHP version/ABI proof unsupported".into());
    }

    if observation.mode != BOUND_MODE
        || observation.intent_binding.as_ref() != Some(binding)
        || observation.consent_id != binding.receipt_id
        || observation.runtime_fingerprint != fingerprint
        || observation.php_version != runtime.php_version
        || observation.composer_version != COMPOSER_VERSION
        || !observation.environment_verified
        || observation.opcache_disabled != exact_system_opcache(runtime)
    {
        return Err(
            "Signed reviewed runtime observation differs from consumed prepare binding".into(),
        );
    }
    intent::require_runtime_binding(store, binding, fingerprint, COMPOSER_VERSION)?;
    Ok(observation)
}
pub(crate) fn verify_observation_reference(
    store: &Store,
    observation_id: &str,
    binding: &intent::IntentBinding,
    fingerprint: &str,
) -> Result<()> {
    verify_bound_observation(store, observation_id, binding, fingerprint).map(|_| ())
}
#[derive(Clone, Copy)]
enum ComposerCommand {
    ValidateLock,
    CheckPlatform,
}
impl VerifiedRuntime {
    fn authorize(&self, store: &Store, cwd: &Path) -> Result<()> {
        match &self.authorization {
            RuntimeAuthorization::StandaloneFixture => {
                if self.observation.mode != MODE || self.observation.intent_binding.is_some() {
                    return Err("Wrong standalone runtime observation mode".into());
                }
                store.verify_composer_runtime_fixture_consumed(&self.observation.consent_id)?;
                let consent: Consent = store.get(
                    COMPOSER_RUNTIME_REVIEW_FIXTURE,
                    &self.observation.consent_id,
                )?;
                if consent.mode != MODE
                    || consent.identity != self.reviewed.identity
                    || consent.repo != self.reviewed.spec.repo
                    || consent.fingerprint != self.observation.runtime_fingerprint
                    || !(consent.issued_at_ms..consent.expires_at_ms).contains(&now_ms()?)
                {
                    return Err("Reviewed runtime authorization changed or expired".into());
                }
            }
            RuntimeAuthorization::BoundPrepare(consumed) => {
                if !bound_fixture_active() {
                    return Err("Dormant bound runtime fixture no longer selected".into());
                }
                let signed: intent::PrepareReceipt = store.get(
                    crate::state::UPGRADE_PREPARE_RECEIPTS,
                    &consumed.binding.receipt_id,
                )?;
                if signed != consumed.receipt
                    || intent::fresh(store, &consumed.binding.intent_id, true)? != consumed.intent
                    || intent::verify_consumed(store, &consumed.binding)? != consumed.intent
                    || !(signed.issued_at_ms..signed.expires_at_ms).contains(&now_ms()?)
                {
                    return Err("Consumed prepare authorization or current source changed".into());
                }
                if verify_bound_observation(
                    store,
                    &self.observation_id,
                    &consumed.binding,
                    &self.reviewed.identity.fingerprint()?,
                )? != self.observation
                    || review_bound_fixture(&consumed.intent)?.identity != self.reviewed.identity
                {
                    return Err("Bound reviewed runtime changed".into());
                }
            }
        }
        if store
            .get::<VerifiedObservation>(COMPOSER_RUNTIME_REVIEW_FIXTURE, &self.observation_id)?
            != self.observation
            || self.observation.runtime_fingerprint != self.reviewed.identity.fingerprint()?
        {
            return Err("Missing signed actual runtime observation".into());
        }
        let mounts = super::super::local_runtime_linux::LocalMounts::load()?;
        if cwd == self.job || !cwd.starts_with(&self.job) || mounts.resolve_bundle(cwd)? != cwd {
            return Err("Exact isolated project context required".into());
        }
        Ok(())
    }
    fn run(&self, store: &Store, cwd: &Path, which: ComposerCommand) -> Result<Vec<u8>> {
        self.authorize(store, cwd)?;
        let mut args = self.reviewed.profile().runtime_args.clone();
        args.push(
            self.reviewed
                .identity
                .entry
                .as_ref()
                .ok_or("Missing PHAR")?
                .to_str()
                .ok_or("Non-UTF8 PHAR")?
                .into(),
        );
        let command_args: &[&str] = match which {
            ComposerCommand::ValidateLock => &[
                "validate",
                "--strict",
                "--check-lock",
                "--no-check-all",
                "--no-check-publish",
            ],
            ComposerCommand::CheckPlatform => &["check-platform-reqs", "--lock"],
        };
        args.extend(command_args.iter().map(|s| (*s).into()));
        args.extend([
            "--no-plugins".into(),
            "--no-scripts".into(),
            "--no-interaction".into(),
        ]);
        command(
            &self.reviewed,
            cwd,
            &self.environment,
            &args,
            Duration::from_secs(30),
        )
    }
    fn consumed(&self) -> Result<&intent::ConsumedPreparation> {
        match &self.authorization {
            RuntimeAuthorization::BoundPrepare(c) => Ok(c),
            _ => Err("Bound prepare required".into()),
        }
    }
    fn local_profile_matches(
        &self,
        profile: &crate::composer_update::local_profile::LocalProfile,
    ) -> Result<()> {
        let c = self.consumed()?;
        if profile.source != c.intent.scope
            || profile.source_digests != c.intent.source
            || profile.changes != c.intent.changes
            || profile.runtime.runtime_inventory_sha256 != self.reviewed.identity.fingerprint()?
        {
            return Err("Local source scope differs from consumed reviewed runtime".into());
        }
        Ok(())
    }
    fn run_cache_key(&self, store: &Store, cwd: &Path, url: &str) -> Result<String> {
        self.authorize(store, cwd)?;
        // Called only with signed provider-derived exact canonical source URL.
        if !url.starts_with("https://api.github.com/repos/") || url.len() > 512 {
            return Err("Invalid reviewed dist cache URL".into());
        }
        let mut args = self.reviewed.profile().runtime_args.clone();
        args.extend([
            "-r".into(),
            "echo sha1($argv[1]);".into(),
            "--".into(),
            url.into(),
        ]);
        let key = String::from_utf8(command(
            &self.reviewed,
            cwd,
            &self.environment,
            &args,
            Duration::from_secs(15),
        )?)?;
        if key.len() != 40
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("Invalid native Composer cache key".into());
        }
        Ok(key)
    }
    fn local_application_fixture(
        &self,
        store: &Store,
        cwd: &Path,
        env: &BTreeMap<OsString, OsString>,
        config: &[u8],
        expected: &str,
    ) -> Result<()> {
        self.authorize(store, cwd)?;
        if !matches!(expected, "3.0.0" | "3.0.2") {
            return Err("Exact synthetic app-check version required".into());
        }
        let script = if crate::composer_update::local_source_provider::ci_guard().is_ok() {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/runtime-composer-2.11.4/synthetic-check.php")
        } else {
            super::composer_fixture::provenance().join("synthetic-check.php")
        };
        if fingerprint_file(&script)?
            != "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
        {
            return Err("Trusted synthetic application script changed".into());
        }
        let mut args = self.reviewed.profile().runtime_args.clone();
        args.extend([
            script.to_str().ok_or("Invalid fixture script")?.into(),
            cwd.to_str().ok_or("Invalid synthetic cwd")?.into(),
            expected.into(),
        ]);
        let result = String::from_utf8(command_exact(
            &self.reviewed,
            cwd,
            env,
            &args,
            Duration::from_secs(30),
            config,
            false,
        )?)?;
        if !result.starts_with(&format!(
            "PASS PHP {} psr/log ",
            self.reviewed.profile().php_version
        )) {
            return Err("Native synthetic application check failed".into());
        }
        Ok(())
    }
    fn local_native_command(
        &self,
        store: &Store,
        cwd: &Path,
        env: &BTreeMap<OsString, OsString>,
        config: &[u8],
        profile: &crate::composer_update::local_profile::LocalProfile,
        op: LocalOperation,
    ) -> Result<Vec<u8>> {
        self.authorize(store, cwd)?;
        self.local_profile_matches(profile)?;
        let mut args = self.reviewed.profile().runtime_args.clone();
        args.push(
            self.reviewed
                .identity
                .entry
                .as_ref()
                .ok_or("Missing PHAR")?
                .to_str()
                .ok_or("Invalid PHAR path")?
                .into(),
        );
        use crate::composer_update::local_profile;
        args.extend(match op {
            LocalOperation::Require => local_profile::require_args(profile)?,
            LocalOperation::Update => local_profile::update_args(profile)?,
            LocalOperation::Validate => [
                "validate",
                "--strict",
                "--check-lock",
                "--no-check-all",
                "--no-check-publish",
                "--no-plugins",
                "--no-scripts",
                "--no-interaction",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            LocalOperation::Install => [
                "install",
                "--prefer-dist",
                "--no-progress",
                "--no-plugins",
                "--no-scripts",
                "--no-interaction",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            LocalOperation::Platform => [
                "check-platform-reqs",
                "--lock",
                "--no-plugins",
                "--no-scripts",
                "--no-interaction",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        });
        command_exact(
            &self.reviewed,
            cwd,
            env,
            &args,
            Duration::from_secs(60),
            config,
            true,
        )
    }
}

/// Exact dormant native execution boundary. Only the test-only portal wrapper
/// invokes this, after the branch lease and both explicit consent phases.
pub(crate) fn resolve_bound_native_candidate(
    store: &Store,
    receipt_id: &str,
    preview: &str,
    source_phrase: &str,
) -> Result<ResolvedCandidate> {
    use crate::composer_update::{local_profile, local_source_provider as provider};
    let signed: intent::PrepareReceipt =
        store.get(crate::state::UPGRADE_PREPARE_RECEIPTS, receipt_id)?;
    let intent_id = &signed.intent_id;
    let fingerprint = signed
        .runtime_identity
        .as_ref()
        .ok_or("Missing typed signed runtime")?
        .fingerprint()?;
    ci_phase("source_preview_binding_start");
    let expected_profile = provider::verify_bound_source_for_prepare(
        store,
        intent_id,
        preview,
        &fingerprint,
        source_phrase,
    )?;
    let temp = tempfile::tempdir()?;
    let job = temp.path().join("composer-bound-native");
    fs::create_dir(&job)?;
    ci_phase("runtime_receipt_consume_start");
    let rt = consume_bound_prepare(store, receipt_id, &job)?;
    ci_phase("runtime_receipt_observation_ok");
    let helper = job.join("key");
    fs::create_dir(&helper)?;
    ci_phase("source_trust_native_cache_key_start");
    let (profile, bundle) = provider::approve_bound_source_for_prepare(
        store,
        intent_id,
        preview,
        &fingerprint,
        source_phrase,
        |url| rt.run_cache_key(store, &helper, url),
    )?;
    if profile != expected_profile {
        return Err("Bound source profile drifted".into());
    }
    ci_phase("source_trust_native_cache_key_ok");
    let repo = &profile.source.repo;
    let m = regular_bytes(&repo.join("composer.json"))?;
    let l = regular_bytes(&repo.join("composer.lock"))?;
    let original = inventory(&profile.source, repo)?;
    let sources =
        local_profile::review_sources(&profile, &bundle.catalogue, &bundle.sources, (&m, &l))?;
    let mut value: serde_json::Value = serde_json::from_slice(OFFLINE_CONFIG)?;
    value["repositories"]["reviewed-local-catalog"] =
        serde_json::json!({"type":"package","package":sources});
    let resolution_config = serde_json::to_vec(&value)?;
    fs::write(job.join("home/config.json"), &resolution_config)?;
    let cwd = job.join("resolve");
    fs::create_dir(&cwd)?;
    crate::snapshot::copy(&profile.source, &cwd)?;
    if inventory(&profile.source, &cwd)? != original {
        return Err("Exact committed resolve snapshot differs".into());
    }
    ci_phase("native_require_start");
    rt.local_native_command(
        store,
        &cwd,
        &rt.environment,
        &resolution_config,
        &profile,
        LocalOperation::Require,
    )?;
    if upgrade_pnpm::strict_json(&regular_bytes(&cwd.join("composer.json"))?)?
        != upgrade_pnpm::strict_json(&local_profile::review(&profile, &m, &l, &bundle.catalogue)?)?
        || regular_bytes(&cwd.join("composer.lock"))? != l
    {
        return Err("Native Composer require changed an unapproved declaration or lock".into());
    }
    ci_phase("native_require_verified_update_start");
    rt.local_native_command(
        store,
        &cwd,
        &rt.environment,
        &resolution_config,
        &profile,
        LocalOperation::Update,
    )?;
    let nm = regular_bytes(&cwd.join("composer.json"))?;
    let nl = regular_bytes(&cwd.join("composer.lock"))?;
    let delta = local_profile::review_candidate_sources(
        &profile,
        (&m, &l),
        (&nm, &nl),
        &bundle.catalogue,
        &bundle.sources,
    )?;
    if delta.is_empty() {
        return Err("Native selected update produced no exact delta".into());
    }
    let strip_pair = |mut map: BTreeMap<String, String>| {
        map.remove("composer.json");
        map.remove("composer.lock");
        map
    };
    if strip_pair(inventory(&profile.source, &cwd)?) != strip_pair(original.clone()) {
        return Err("Native resolver changed unrelated tracked files".into());
    }
    let frozen = |phase: &str,
                  manifest: &[u8],
                  lock: &[u8],
                  version: &str|
     -> Result<BTreeMap<String, String>> {
        let phase_dir = job.join(phase);
        fs::create_dir(&phase_dir)?;
        let env = controlled_env(&rt.reviewed, &phase_dir)?;
        let snapshot = phase_dir.join("snapshot");
        fs::create_dir(&snapshot)?;
        crate::snapshot::copy(&profile.source, &snapshot)?;
        fs::write(snapshot.join("composer.json"), manifest)?;
        fs::write(snapshot.join("composer.lock"), lock)?;
        let tracked = inventory(&profile.source, &snapshot)?;
        let locked = upgrade_pnpm::strict_json(lock)?;
        let rows = locked["packages"]
            .as_array()
            .ok_or("Missing lock packages")?
            .iter()
            .chain(
                locked["packages-dev"]
                    .as_array()
                    .ok_or("Missing dev packages")?,
            )
            .collect::<Vec<_>>();
        let mut expected = BTreeMap::new();
        let mut total = 0usize;
        for package in &rows {
            let name = package["name"].as_str().ok_or("Missing exact name")?;
            let ver = package["version"].as_str().ok_or("Missing exact version")?;
            let src = bundle
                .sources
                .iter()
                .find(|s| s.name == name && s.version == ver)
                .ok_or("Unreviewed exact source")?;
            if package["source"]["url"] != src.source_url
                || package["dist"]["url"] != src.dist_url
                || package["source"]["reference"] != src.reference
                || package["dist"]["reference"] != src.reference
            {
                return Err("Frozen lock source differs".into());
            }
            let data = bundle.archive(name, ver)?;
            total = total
                .checked_add(data.len())
                .ok_or("Local cache budget overflow")?;
            if total > 24 * 1024 * 1024 || scan::hash(data) != src.archive_sha256 {
                return Err("Reviewed cache differs or excessive".into());
            }
            let cache = phase_dir
                .join("cache/files")
                .join(name)
                .join(format!("{}.zip", src.cache_key));
            fs::create_dir_all(cache.parent().ok_or("Missing cache parent")?)?;
            fs::write(&cache, data)?;
            let mut perms = fs::metadata(&cache)?.permissions();
            perms.set_readonly(true);
            fs::set_permissions(&cache, perms)?;
            let github = src
                .source_url
                .strip_prefix("https://github.com/")
                .and_then(|x| x.strip_suffix(".git"))
                .ok_or("Noncanonical source")?;
            let (owner, reponame) = github.split_once('/').ok_or("Invalid source repo")?;
            let root = format!("{owner}-{reponame}-{}", &src.reference[..7]);
            let files =
                crate::archive_proof::reviewed_local_composer_zip(&src.reference, &root, data)?;
            if expected
                .insert(name.to_owned(), (src, files, cache))
                .is_some()
            {
                return Err("Duplicate exact lock package".into());
            }
        }
        for op in [
            LocalOperation::Validate,
            LocalOperation::Install,
            LocalOperation::Platform,
        ] {
            rt.local_native_command(store, &snapshot, &env, OFFLINE_CONFIG, &profile, op)?;
        }
        let check = || -> Result<BTreeMap<String, String>> {
            if inventory(&profile.source, &snapshot)? != tracked
                || regular_bytes(&snapshot.join("composer.json"))? != manifest
                || regular_bytes(&snapshot.join("composer.lock"))? != lock
            {
                return Err("Native frozen phase changed exact tracked bytes".into());
            }
            let installed = upgrade_pnpm::strict_json(&regular_bytes(
                &snapshot.join("vendor/composer/installed.json"),
            )?)?;
            let pkgs = installed["packages"]
                .as_array()
                .ok_or("Missing native installed packages")?;
            if pkgs.len() != expected.len() {
                return Err("Unexpected installed package count".into());
            }
            let mut versions = BTreeMap::new();
            for row in &rows {
                let name = row["name"].as_str().ok_or("Missing locked name")?;
                let (src, files, cache) = expected.get(name).ok_or("Missing approved source")?;
                let actual = pkgs
                    .iter()
                    .find(|p| p["name"] == name && p["version"] == src.version)
                    .ok_or("Wrong installed release")?;
                if actual["installation-source"] != "dist"
                    || actual["source"] != row["source"]
                    || actual["dist"] != row["dist"]
                    || actual["autoload"] != row["autoload"]
                    || super::composer_fixture::walk_files(&snapshot.join("vendor").join(name))?
                        != *files
                    || scan::hash(&regular_bytes(cache)?) != src.archive_sha256
                {
                    return Err(
                        "Installed package differs from reviewed exact content or metadata".into(),
                    );
                }
                versions.insert(name.into(), src.version.clone());
            }
            Ok(versions)
        };
        let first = check()?;
        rt.local_application_fixture(store, &snapshot, &env, OFFLINE_CONFIG, version)?;
        if check()? != first {
            return Err("Separate trusted check changed installed evidence".into());
        }
        Ok(first)
    };
    ci_phase("native_update_verified_frozen_baseline_start");
    let baseline = frozen("baseline", &m, &l, "3.0.0")?;
    ci_phase("frozen_baseline_ok_candidate_start");
    let updated = frozen("candidate", &nm, &nl, "3.0.2")?;
    ci_phase("frozen_candidate_ok_signed_review_start");
    if inventory(&profile.source, repo)? != original
        || repository::scope(repo, &profile.source.branch)? != profile.source
    {
        return Err("Original tracked project changed during preparation".into());
    }
    super::composer_fixture::local_native::high_level::record_bound_native_candidate(
        store,
        rt.consumed()?,
        profile,
        bundle,
        source_phrase,
        &rt.observation_id,
        &fingerprint,
        nm,
        nl,
        baseline,
        updated,
    )
}
#[derive(Clone, Copy)]
enum LocalOperation {
    Require,
    Update,
    Validate,
    Install,
    Platform,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_php85_system_opcache_policy() {
        let baseline = vec!["Core".into(), "json".into()];
        let names = module_names(&baseline, false).unwrap();
        assert!(exact_zend_policy(false, &names, &[], false));
        assert!(!exact_zend_policy(
            false,
            &names,
            &["Zend OPcache".into()],
            false
        ));
        assert!(!exact_zend_policy(false, &names, &[], true));
        let mut modules = baseline.clone();
        modules.push("Zend OPcache".into());
        assert!(module_names(&modules, false).is_err());
        let names = module_names(&modules, true).unwrap();
        assert!(exact_zend_policy(
            true,
            &names,
            &["Zend OPcache".into()],
            true
        ));
        assert!(!exact_zend_policy(
            true,
            &names,
            &["Zend OPcache".into()],
            false
        ));
        assert!(!exact_zend_policy(true, &names, &[], true));
        assert!(!exact_zend_policy(
            true,
            &names,
            &["Zend OPcache".into(), "Xdebug".into()],
            true
        ));
        assert!(!exact_zend_policy(
            true,
            &module_names(&baseline, true).unwrap(),
            &["Zend OPcache".into()],
            true
        ));
        for alias in ["zend_opcache", "ZEND_OPCACHE", "Zend Opcache", "X debug"] {
            assert!(module_names(&[alias.into()], true).is_err());
        }
        assert!(module_names(&["Zend OPcache".into(), "Zend OPcache".into()], true).is_err());
        assert!(allowed_builtin(true, "zend_opcache"));
        assert!(!allowed_builtin(false, "zend_opcache"));
        assert!(!allowed_builtin(true, "xdebug"));
        assert!(allowed_builtin(true, "lexbor"));
        assert!(!allowed_builtin(false, "lexbor"));
        assert!(!allowed_builtin(true, "lexbor_extra"));
        assert!(required_builtin_companions(false, &names));
        assert!(!required_builtin_companions(true, &names));
        let only_uri = module_names(&["uri".into()], true).unwrap();
        assert!(!required_builtin_companions(true, &only_uri));
        let pair = module_names(&["uri".into(), "lexbor".into()], true).unwrap();
        assert!(required_builtin_companions(true, &pair));
        let unknown = module_names(
            &[
                "json".into(),
                "Zend OPcache".into(),
                "uri".into(),
                "lexbor".into(),
                "xdebug".into(),
                "another_module".into(),
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            rejected_builtin_names(true, &unknown),
            ["another_module", "xdebug"]
        );
        assert_eq!(CI_OPCACHE_ARGS.len(), 12);
    }
    use std::os::unix::fs::symlink;
    #[test]
    #[ignore = "approved exact bound synthetic runtime and captured public source; actual native offline commands"]
    fn composer_bound_source_native_resolve_and_frozen_fixture() {
        use crate::composer_update::{local_profile, local_source_provider as provider};
        let (t, store, intent_id, fp) = provider::tests::bound_fixture_setup();
        with_bound_runtime_fixture(|| {
            let review =
                provider::portal_review(&store, "psrfixture", "main", &intent_id, &fp).unwrap();
            let rid = review["reviewId"].as_str().unwrap();
            let view = provider::tests::portal_fetch_captured(
                &store,
                "psrfixture",
                "main",
                &intent_id,
                rid,
                review["lookupConfirmation"].as_str().unwrap(),
            )
            .unwrap();
            let preview = view["previewId"].as_str().unwrap();
            let source_phrase = view["sourceConfirmation"].as_str().unwrap();
            let guard =
                crate::upgrade::portal_flow::BranchLease::acquire(&store, "psrfixture", "main")
                    .unwrap();
            guard.require_intent(&store, &intent_id).unwrap();
            assert!(
                provider::verify_bound_source_for_prepare(&store, &intent_id, preview, &fp, "YES")
                    .is_err()
            );
            let profile = provider::verify_bound_source_for_prepare(
                &store,
                &intent_id,
                preview,
                &fp,
                source_phrase,
            )
            .unwrap();
            let receipt = intent::approve_prepare_with_runtime(
                &store,
                "psrfixture",
                &intent_id,
                &format!("PREPARE UPGRADES {}", &intent_id[..12]),
                Some(&format!("RUN TRUSTED CHECKS {}", &intent_id[..12])),
                &fp,
                &format!("TRUST RUNTIME {}", &fp[..12]),
            )
            .unwrap();
            let job = t.path().join("bound-native-job");
            fs::create_dir(&job).unwrap();
            let rt = consume_bound_prepare(&store, &receipt, &job).unwrap();
            let helper = job.join("source-cache-key");
            fs::create_dir(&helper).unwrap();
            let (loaded, bundle) = provider::approve_bound_source_for_prepare(
                &store,
                &intent_id,
                preview,
                &fp,
                source_phrase,
                |url| rt.run_cache_key(&store, &helper, url),
            )
            .unwrap();
            assert_eq!(loaded, profile);
            let repo = &profile.source.repo;
            let m = regular_bytes(&repo.join("composer.json")).unwrap();
            let l = regular_bytes(&repo.join("composer.lock")).unwrap();
            let other = regular_bytes(&repo.join("unrelated.txt")).unwrap();
            let sources = local_profile::review_sources(
                &profile,
                &bundle.catalogue,
                &bundle.sources,
                (&m, &l),
            )
            .unwrap();
            let mut value: serde_json::Value = serde_json::from_slice(OFFLINE_CONFIG).unwrap();
            value["repositories"]["reviewed-local-catalog"] =
                serde_json::json!({"type":"package","package":sources});
            let resolution_config = serde_json::to_vec(&value).unwrap();
            fs::write(job.join("home/config.json"), &resolution_config).unwrap();
            let cwd = job.join("resolve");
            fs::create_dir(&cwd).unwrap();
            crate::snapshot::copy(&profile.source, &cwd).unwrap();
            rt.local_native_command(
                &store,
                &cwd,
                &rt.environment,
                &resolution_config,
                &profile,
                LocalOperation::Require,
            )
            .unwrap();
            assert_eq!(
                upgrade_pnpm::strict_json(&regular_bytes(&cwd.join("composer.json")).unwrap())
                    .unwrap(),
                upgrade_pnpm::strict_json(
                    &local_profile::review(&profile, &m, &l, &bundle.catalogue).unwrap()
                )
                .unwrap()
            );
            assert_eq!(regular_bytes(&cwd.join("composer.lock")).unwrap(), l);
            rt.local_native_command(
                &store,
                &cwd,
                &rt.environment,
                &resolution_config,
                &profile,
                LocalOperation::Update,
            )
            .unwrap();
            let nm = regular_bytes(&cwd.join("composer.json")).unwrap();
            let nl = regular_bytes(&cwd.join("composer.lock")).unwrap();
            let delta = local_profile::review_candidate_sources(
                &profile,
                (&m, &l),
                (&nm, &nl),
                &bundle.catalogue,
                &bundle.sources,
            )
            .unwrap();
            assert!(!delta.is_empty());
            assert_eq!(regular_bytes(&cwd.join("unrelated.txt")).unwrap(), other);
            for (phase, manifest, lock, expected) in [
                ("baseline", &m, &l, "3.0.0"),
                ("candidate", &nm, &nl, "3.0.2"),
            ] {
                let phase_dir = job.join(phase);
                fs::create_dir(&phase_dir).unwrap();
                let env = controlled_env(&rt.reviewed, &phase_dir).unwrap();
                let snapshot = phase_dir.join("snapshot");
                fs::create_dir(&snapshot).unwrap();
                crate::snapshot::copy(&profile.source, &snapshot).unwrap();
                fs::write(snapshot.join("composer.json"), manifest).unwrap();
                fs::write(snapshot.join("composer.lock"), lock).unwrap();
                let locked = upgrade_pnpm::strict_json(lock).unwrap();
                let rows = locked["packages"].as_array().unwrap();
                let mut expected_files = Vec::new();
                for package in rows {
                    let name = package["name"].as_str().unwrap();
                    let version = package["version"].as_str().unwrap();
                    let src = bundle
                        .sources
                        .iter()
                        .find(|s| s.name == name && s.version == version)
                        .unwrap();
                    let data = bundle.archive(name, version).unwrap();
                    assert_eq!(scan::hash(data), src.archive_sha256);
                    let cache = phase_dir
                        .join("cache/files")
                        .join(name)
                        .join(format!("{}.zip", src.cache_key));
                    fs::create_dir_all(cache.parent().unwrap()).unwrap();
                    fs::write(&cache, data).unwrap();
                    let mut perms = fs::metadata(&cache).unwrap().permissions();
                    perms.set_readonly(true);
                    fs::set_permissions(&cache, perms).unwrap();
                    let github = src
                        .source_url
                        .strip_prefix("https://github.com/")
                        .unwrap()
                        .strip_suffix(".git")
                        .unwrap();
                    let (owner, reponame) = github.split_once('/').unwrap();
                    let root = format!("{owner}-{reponame}-{}", &src.reference[..7]);
                    let files = crate::archive_proof::reviewed_local_composer_zip(
                        &src.reference,
                        &root,
                        data,
                    )
                    .unwrap();
                    expected_files.push((name, version, files, cache, src.archive_sha256.clone()));
                }
                for op in [
                    LocalOperation::Validate,
                    LocalOperation::Install,
                    LocalOperation::Platform,
                ] {
                    rt.local_native_command(&store, &snapshot, &env, OFFLINE_CONFIG, &profile, op)
                        .unwrap();
                }
                let check = || {
                    assert_eq!(
                        &regular_bytes(&snapshot.join("composer.json")).unwrap(),
                        manifest
                    );
                    assert_eq!(
                        &regular_bytes(&snapshot.join("composer.lock")).unwrap(),
                        lock
                    );
                    assert_eq!(
                        regular_bytes(&snapshot.join("unrelated.txt")).unwrap(),
                        other
                    );
                    let installed = upgrade_pnpm::strict_json(
                        &regular_bytes(&snapshot.join("vendor/composer/installed.json")).unwrap(),
                    )
                    .unwrap();
                    let pkgs = installed["packages"].as_array().unwrap();
                    assert_eq!(pkgs.len(), expected_files.len());
                    for (name, version, files, cache, hash) in &expected_files {
                        assert!(pkgs.iter().any(|p| p["name"] == *name
                            && p["version"] == *version
                            && p["installation-source"] == "dist"));
                        assert_eq!(
                            &super::super::composer_fixture::walk_files(
                                &snapshot.join("vendor").join(name)
                            )
                            .unwrap(),
                            files
                        );
                        assert_eq!(&scan::hash(&regular_bytes(cache).unwrap()), hash);
                    }
                };
                check();
                rt.local_application_fixture(&store, &snapshot, &env, OFFLINE_CONFIG, expected)
                    .unwrap();
                check();
            }
            let (review_id, review) = crate::upgrade::record_bound_review(
                &store,
                rt.consumed().unwrap(),
                &nm,
                &nl,
                crate::upgrade::Proofs::Composer(&bundle.catalogue),
            )
            .unwrap();
            assert_eq!(review.scope, profile.source);
            assert!(!review_id.is_empty());
            assert_eq!(regular_bytes(&repo.join("composer.json")).unwrap(), m);
            assert_eq!(regular_bytes(&repo.join("composer.lock")).unwrap(), l);
            assert_eq!(regular_bytes(&repo.join("unrelated.txt")).unwrap(), other);
            assert!(
                provider::verify_bound_source_for_prepare(
                    &store,
                    &intent_id,
                    preview,
                    &fp,
                    source_phrase
                )
                .is_err()
            );
            drop(guard);
            println!(
                "PASS one consumed typed PrepareReceipt + persisted source trust; actual native require/update, frozen validate/install/platform, exact installed content and separate app checks; signed semantic review, original unrelated files preserved"
            );
        });
    }
    fn fixture_root() -> (tempfile::TempDir, PathBuf, Discovery) {
        assert!(super::super::composer_fixture::approved());
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("project");
        fs::create_dir(&repo).unwrap();
        let spec = Discovery::fixture(repo.clone()).unwrap();
        (t, repo, spec)
    }
    fn normal(spec: &Discovery) -> Discovery {
        Discovery::normal(
            spec.repo.clone(),
            spec.php.clone(),
            spec.phar.clone(),
            spec.extension_dir.clone(),
            spec.extension_names.clone(),
        )
    }
    #[test]
    fn composer_runtime_optional_identity_preserves_legacy_node_bytes() {
        // This is the prior Node struct exactly, without the dormant optional field.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Legacy {
            adapter: Adapter,
            expected_version: String,
            executable: PathBuf,
            executable_sha256: String,
            entry: Option<PathBuf>,
            entry_sha256: Option<String>,
            bundle_root: Option<PathBuf>,
            bundle_sha256: Option<String>,
            bundle_files: usize,
        }
        let old = Legacy {
            adapter: Adapter::PnpmV9,
            expected_version: "9.15.9".into(),
            executable: "/fixture/node".into(),
            executable_sha256: "a".repeat(64),
            entry: Some("/fixture/pnpm/bin/pnpm.cjs".into()),
            entry_sha256: Some("b".repeat(64)),
            bundle_root: Some("/fixture/pnpm".into()),
            bundle_sha256: Some("c".repeat(64)),
            bundle_files: 7,
        };
        let bytes = serde_json::to_vec(&old).unwrap();
        let new: RuntimeIdentity = serde_json::from_slice(&bytes).unwrap();
        assert!(new.composer_runtime.is_none());
        assert_eq!(serde_json::to_vec(&new).unwrap(), bytes);
        assert_eq!(new.fingerprint().unwrap(), scan::hash(&bytes));
        assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
    }
    #[test]
    #[ignore = "explicit approved exact Linux PHP/Composer fixture, no external network or installation"]
    fn reviewed_composer_runtime_profile_negative_paths_and_tamper() {
        let (t, repo, spec) = fixture_root();
        let native = normal(&spec);
        let r = native.review().unwrap();
        assert!(matches!(r.profile().loader, LoaderTrust::TrustedSystem));
        assert!(r.profile().runtime_args[0] == "-n");
        assert_eq!(r.profile().extensions.len(), 13);
        assert!(
            r.profile()
                .extensions
                .iter()
                .all(|x| x.path.starts_with(&native.extension_dir) && x.sha256.len() == 64)
        );
        let mut bad = native.clone();
        bad.extension_names.push("xdebug".into());
        assert!(bad.review().is_err());
        let mut bad = native.clone();
        bad.extension_names.push("zip".into());
        assert!(bad.review().is_err());
        let mut bad = native.clone();
        bad.extension_dir = t.path().join("wrong-abi");
        fs::create_dir(&bad.extension_dir).unwrap();
        assert!(bad.review().is_err());
        let wrapper = t.path().join("composer-wrapper.phar");
        fs::write(
            &wrapper,
            b"#!/usr/bin/env php\n<?php require '/not-executed/bootstrap.php';\n",
        )
        .unwrap();
        let mut bad = native.clone();
        bad.phar = wrapper;
        assert!(bad.review().is_err());
        let php_wrapper = t.path().join("php");
        fs::write(&php_wrapper, b"#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&php_wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let mut bad = native.clone();
        bad.php = php_wrapper;
        assert!(bad.review().is_err());
        let link = t.path().join("linked-composer.phar");
        symlink(&native.phar, &link).unwrap();
        let mut bad = native.clone();
        bad.phar = link;
        assert!(bad.review().is_err());
        let abi_dir = t.path().join(ABI);
        fs::create_dir(&abi_dir).unwrap();
        symlink(native.extension_dir.join("zip.so"), abi_dir.join("zip.so")).unwrap();
        let mut bad = native.clone();
        bad.extension_dir = abi_dir.clone();
        bad.extension_names = vec!["zip".into()];
        assert!(bad.review().is_err());
        fs::remove_file(abi_dir.join("zip.so")).unwrap();
        fs::copy(native.extension_dir.join("zip.so"), abi_dir.join("zip.so")).unwrap();
        let copied = t.path().join("reviewed-composer.phar");
        fs::copy(&native.phar, &copied).unwrap();
        let mut changed = native.clone();
        changed.phar = copied.clone();
        changed.extension_dir = abi_dir.clone();
        changed.extension_names = vec!["zip".into()];
        let rt = changed.review().unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        assert!(approve(&store, &rt, "YES").is_err());
        let receipt = approve(&store, &rt, &rt.confirm_phrase().unwrap()).unwrap();
        let job = t.path().join("not-executed");
        fs::create_dir(&job).unwrap();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(abi_dir.join("zip.so"))
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        use std::io::Write;
        file.write_all(&[0x7f]).unwrap();
        drop(file);
        assert!(consume_and_verify(&store, rt, &receipt, &job).is_err());
        assert!(fs::read_dir(&job).unwrap().next().is_none());
        // PHAR mutation invalidates its local structure/hash before any execution.
        let rt = changed.review().unwrap();
        let receipt = approve(&store, &rt, &rt.confirm_phrase().unwrap()).unwrap();
        let mut f = fs::OpenOptions::new().append(true).open(&copied).unwrap();
        f.write_all(b"tamper").unwrap();
        drop(f);
        assert!(consume_and_verify(&store, rt, &receipt, &job).is_err());
        assert!(fs::read_dir(job).unwrap().next().is_none());
        assert!(repo.is_dir());
        assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
    }
    #[test]
    #[ignore = "actual explicitly approved copied PHP/PHAR fixture; no live network, native validate/platform only"]
    fn reviewed_composer_runtime_actual_isolated_native_commands() {
        let (t, repo, spec) = fixture_root();
        if env::var("BRANCHMINT_TEST_AMBIENT_SENTINELS").as_deref() == Ok("1") {
            for k in [
                "PHPRC",
                "PHP_INI_SCAN_DIR",
                "COMPOSER_AUTH",
                "COMPOSER",
                "HTTP_PROXY",
                "HTTPS_PROXY",
            ] {
                assert!(
                    env::var_os(k).is_some(),
                    "Missing explicit synthetic ambient sentinel"
                );
            }
        }
        let no_loader = normal(&spec).review().unwrap();
        assert!(matches!(
            no_loader.profile().loader,
            LoaderTrust::TrustedSystem
        ));
        let blank = t.path().join("normal-env-only");
        fs::create_dir(&blank).unwrap();
        let e = controlled_env(&no_loader, &blank).unwrap();
        for key in [
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "COMPOSER_AUTH",
            "COMPOSER",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "GIT_CONFIG_COUNT",
        ] {
            assert!(!e.contains_key(&OsString::from(key)));
        }
        // The copied cloud PHP binary requires its explicitly reviewed argon2
        // compatibility library. This is not an ordinary production LD override.
        let rt = spec.review().unwrap();
        let phrase = rt.confirm_phrase().unwrap();
        let identity = rt.identity.clone();
        assert!(matches!(
            rt.profile().loader,
            LoaderTrust::ApprovedFixtureCompatibility { .. }
        ));
        let store = Store::new(&t.path().join("state")).unwrap();
        assert!(approve(&store, &rt, "no").is_err());
        let receipt = approve(&store, &rt, &phrase).unwrap();
        let job = t.path().join("isolated");
        fs::create_dir(&job).unwrap();
        let verified = consume_and_verify(&store, rt, &receipt, &job).unwrap();
        assert_eq!(verified.observation.php_version, PHP_VERSION);
        assert_eq!(verified.observation.composer_version, COMPOSER_VERSION);
        assert!(verified.observation.environment_verified);
        assert_eq!(
            verified.observation.runtime_fingerprint,
            identity.fingerprint().unwrap()
        );
        let again = t.path().join("replay-must-not-run");
        fs::create_dir(&again).unwrap();
        assert!(consume_and_verify(&store, spec.review().unwrap(), &receipt, &again).is_err());
        assert!(fs::read_dir(again).unwrap().next().is_none());
        let cwd = job.join("snapshot");
        fs::create_dir(&cwd).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-composer-2.11.4");
        let m = fs::read(fixture.join("baseline-composer.json")).unwrap();
        let l = fs::read(fixture.join("baseline-composer.lock")).unwrap();
        fs::write(cwd.join("composer.json"), &m).unwrap();
        fs::write(cwd.join("composer.lock"), &l).unwrap();
        assert!(
            verified
                .run(&store, &repo, ComposerCommand::ValidateLock)
                .is_err()
        );
        verified
            .run(&store, &cwd, ComposerCommand::ValidateLock)
            .unwrap();
        verified
            .run(&store, &cwd, ComposerCommand::CheckPlatform)
            .unwrap();
        assert_eq!(fs::read(cwd.join("composer.json")).unwrap(), m);
        assert_eq!(fs::read(cwd.join("composer.lock")).unwrap(), l);
        assert!(!cwd.join("vendor").exists());
        // Ambient user config must not be read; controlled home tamper also blocks.
        fs::write(job.join("home/config.json"), b"{}\n").unwrap();
        assert!(
            verified
                .run(&store, &cwd, ComposerCommand::CheckPlatform)
                .is_err()
        );
        assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
        eprintln!(
            "PASS actual reviewed PHP {} + Composer {}, no ambient ini/scans/env; explicit {} dynamic modules, {} verified total modules; isolated native validate/platform commands immutable, signed consent replay and home drift denied; fixture-only reviewed compatibility library, not hard OS isolation",
            PHP_VERSION,
            COMPOSER_VERSION,
            identity.composer_runtime.as_ref().unwrap().extensions.len(),
            verified.observation.loaded_modules.len()
        );
    }
    #[test]
    #[ignore = "approved exact Linux synthetic Composer runtime; existing signed prepare receipt only, no direct network"]
    fn composer_bound_runtime_existing_prepare_receipt_actual_native() {
        use crate::{
            approval::{self, Selection},
            nuget, project,
            scan::{self, Lookup, ScanLookups},
        };
        let (t, repo, _spec) = fixture_root();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-composer-2.11.4");
        let m = fs::read(fixture.join("baseline-composer.json")).unwrap();
        let l = fs::read(fixture.join("baseline-composer.lock")).unwrap();
        fs::write(repo.join("composer.json"), &m).unwrap();
        fs::write(repo.join("composer.lock"), &l).unwrap();
        repository::git(&repo, &["add", "composer.json", "composer.lock"]).unwrap();
        repository::git(
            &repo,
            &["commit", "-m", "Exact synthetic bound Composer runtime"],
        )
        .unwrap();
        let catalogue: composer::FixtureCatalog =
            serde_json::from_slice(&fs::read(fixture.join("proofs.json")).unwrap()).unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let (project_binding, _) = project::save(
            &store,
            project::Input {
                id: "psrfixture".into(),
                name: "Synthetic PSR runtime".into(),
                repo: repo.clone(),
                default_branch: "main".into(),
                branches: vec!["main".into()],
                public_npm: false,
                allowed_scopes: vec![],
                public_composer_packages: vec!["psr/log".into(), "psr/container".into()],
                public_yarn_packages: vec![],
                public_bun_packages: vec![],
                public_nuget_packages: vec![],
                public_nested_npm: false,
                notifications: None,
            },
            false,
            "REGISTER PROJECT psrfixture",
        )
        .unwrap();
        let mut report = scan::scan_with_lookups(
            &repo,
            "main",
            false,
            ScanLookups {
                root: Lookup::None,
                composer: composer::Lookup::Fixture(&catalogue),
                nested: Lookup::None,
                yarn: Lookup::None,
                bun: Lookup::None,
                nuget: nuget::Lookup::None,
            },
        )
        .unwrap();
        report.project = Some(project_binding);
        let (scan_id, _) = approval::store_report(&store, report).unwrap();
        let (intent_id, plan) = intent::record_intent(
            &store,
            &scan_id,
            Adapter::ComposerRoot,
            &[Selection {
                id: "composer:.:require:psr/log".into(),
                target: Some("3.0.2".into()),
            }],
        )
        .unwrap();
        // Strict/historical fixture preview stays byte-identical outside the
        // scoped new typed path, even if the test environment flag is present.
        let old = intent::runtime_preview(&store, "psrfixture", &intent_id).unwrap();
        assert!(old.composer_runtime.is_none());
        assert_eq!(
            old,
            super::super::composer_fixture::discover(&plan)
                .unwrap()
                .identity()
                .unwrap()
        );
        let no_job = t.path().join("unselected-job");
        fs::create_dir(&no_job).unwrap();
        assert!(consume_bound_prepare(&store, &"0".repeat(64), &no_job).is_err());
        assert!(fs::read_dir(&no_job).unwrap().next().is_none());
        with_bound_runtime_fixture(|| {
            let identity = intent::runtime_preview(&store, "psrfixture", &intent_id).unwrap();
            assert!(identity.composer_runtime.is_some());
            assert_ne!(identity.fingerprint().unwrap(), old.fingerprint().unwrap());
            assert!(
                store
                    .artifact_ids(COMPOSER_RUNTIME_REVIEW_FIXTURE)
                    .unwrap()
                    .is_empty()
            );
            assert!(
                store
                    .artifact_ids(crate::state::UPGRADE_PREPARE_RECEIPTS)
                    .unwrap()
                    .is_empty()
            );
            let fp = identity.fingerprint().unwrap();
            let prepare = format!("PREPARE UPGRADES {}", &intent_id[..12]);
            let checks = format!("RUN TRUSTED CHECKS {}", &intent_id[..12]);
            let trust = format!("TRUST RUNTIME {}", &fp[..12]);
            assert!(
                intent::approve_prepare_with_runtime(
                    &store,
                    "wrong",
                    &intent_id,
                    &prepare,
                    Some(&checks),
                    &fp,
                    &trust
                )
                .is_err()
            );
            assert!(
                intent::approve_prepare_with_runtime(
                    &store,
                    "psrfixture",
                    &intent_id,
                    &prepare,
                    Some(&checks),
                    &fp,
                    "YES"
                )
                .is_err()
            );
            assert!(
                intent::approve_prepare_with_runtime(
                    &store,
                    "psrfixture",
                    &intent_id,
                    &prepare,
                    Some(&checks),
                    &old.fingerprint().unwrap(),
                    &trust
                )
                .is_err()
            );
            let metadata_only =
                intent::approve_prepare(&store, &intent_id, &prepare, Some(&checks)).unwrap();
            let no_checks = intent::approve_prepare_with_runtime(
                &store,
                "psrfixture",
                &intent_id,
                &prepare,
                None,
                &fp,
                &trust,
            )
            .unwrap();
            let receipt_id = intent::approve_prepare_with_runtime(
                &store,
                "psrfixture",
                &intent_id,
                &prepare,
                Some(&checks),
                &fp,
                &trust,
            )
            .unwrap();
            let signed: intent::PrepareReceipt = store
                .get(crate::state::UPGRADE_PREPARE_RECEIPTS, &receipt_id)
                .unwrap();
            assert_eq!(signed.runtime_identity.as_ref(), Some(&identity));
            assert!(signed.trusted_checks);
            let job = t.path().join("bound-native-job");
            fs::create_dir(&job).unwrap();
            for bad_id in [metadata_only, no_checks] {
                assert!(consume_bound_prepare(&store, &bad_id, &job).is_err());
                assert!(!store.upgrade_prepare_consumed(&bad_id).unwrap());
                assert!(fs::read_dir(&job).unwrap().next().is_none());
            }
            let mut bad = signed.clone();
            bad.runtime_identity.as_mut().unwrap().executable_sha256 = "0".repeat(64);
            let id = store
                .put(crate::state::UPGRADE_PREPARE_RECEIPTS, &bad)
                .unwrap();
            assert!(consume_bound_prepare(&store, &id, &job).is_err());
            assert!(!store.upgrade_prepare_consumed(&id).unwrap());
            let mut bad = signed.clone();
            bad.expires_at_ms = 0;
            let id = store
                .put(crate::state::UPGRADE_PREPARE_RECEIPTS, &bad)
                .unwrap();
            assert!(consume_bound_prepare(&store, &id, &job).is_err());
            assert!(!store.upgrade_prepare_consumed(&id).unwrap());
            let mut bad = signed.clone();
            bad.runtime_identity = Some(old.clone());
            let id = store
                .put(crate::state::UPGRADE_PREPARE_RECEIPTS, &bad)
                .unwrap();
            assert!(consume_bound_prepare(&store, &id, &job).is_err());
            assert!(!store.upgrade_prepare_consumed(&id).unwrap());
            assert!(fs::read_dir(&job).unwrap().next().is_none());
            assert!(
                store
                    .artifact_ids(COMPOSER_RUNTIME_REVIEW_FIXTURE)
                    .unwrap()
                    .is_empty(),
                "No independent runtime consent/probe may be created before existing prepare consumed"
            );
            let verified = consume_bound_prepare(&store, &receipt_id, &job).unwrap();
            assert!(store.upgrade_prepare_consumed(&receipt_id).unwrap());
            assert_eq!(verified.observation.mode, BOUND_MODE);
            assert_eq!(verified.observation.runtime_fingerprint, fp);
            let binding = verified.observation.intent_binding.clone().unwrap();
            assert_eq!(binding.intent_id, intent_id);
            assert_eq!(binding.receipt_id, receipt_id);
            assert_eq!(binding.project, plan.project);
            // Exactly ONE runtime state object: signed actual observation, no
            // standalone runtime authorization receipt or duplicate user prompt.
            assert_eq!(
                store.artifact_ids(COMPOSER_RUNTIME_REVIEW_FIXTURE).unwrap(),
                vec![verified.observation_id.clone()]
            );
            assert_eq!(
                verify_bound_observation(&store, &verified.observation_id, &binding, &fp).unwrap(),
                verified.observation
            );
            let cwd = job.join("snapshot");
            fs::create_dir(&cwd).unwrap();
            crate::snapshot::copy(&plan.scope, &cwd).unwrap();
            assert_eq!(fs::read(cwd.join("composer.json")).unwrap(), m);
            assert_eq!(fs::read(cwd.join("composer.lock")).unwrap(), l);
            verified
                .run(&store, &cwd, ComposerCommand::ValidateLock)
                .unwrap();
            verified
                .run(&store, &cwd, ComposerCommand::CheckPlatform)
                .unwrap();
            assert_eq!(fs::read(cwd.join("composer.json")).unwrap(), m);
            assert_eq!(fs::read(cwd.join("composer.lock")).unwrap(), l);
            assert_eq!(fs::read(repo.join("composer.json")).unwrap(), m);
            assert_eq!(fs::read(repo.join("composer.lock")).unwrap(), l);
            assert!(
                repository::git(&repo, &["status", "--porcelain"])
                    .unwrap()
                    .is_empty()
            );
            let mut wrong = binding.clone();
            wrong.receipt_id = "0".repeat(64);
            assert!(
                verify_bound_observation(&store, &verified.observation_id, &wrong, &fp).is_err()
            );
            assert!(
                verify_bound_observation(
                    &store,
                    &verified.observation_id,
                    &binding,
                    &"0".repeat(64)
                )
                .is_err()
            );
            // Current execution blocks source drift; historic signed observation
            // remains readable for future rollback without current runtime or source.
            fs::write(repo.join("composer.json"), b"{}\n").unwrap();
            assert!(
                verified
                    .run(&store, &cwd, ComposerCommand::CheckPlatform)
                    .is_err()
            );
            assert_eq!(
                verify_bound_observation(&store, &verified.observation_id, &binding, &fp).unwrap(),
                verified.observation
            );
            fs::write(repo.join("composer.json"), &m).unwrap();
            let observation_id = verified.observation_id.clone();
            drop(verified);
            let reopened = Store::new(&t.path().join("state")).unwrap();
            assert!(verify_bound_observation(&reopened, &observation_id, &binding, &fp).is_ok());
            let replay = t.path().join("bound-replay");
            fs::create_dir(&replay).unwrap();
            assert!(consume_bound_prepare(&reopened, &receipt_id, &replay).is_err());
            assert!(fs::read_dir(replay).unwrap().next().is_none());
            assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
            eprintln!(
                "PASS exact existing signed PrepareReceipt only: reviewed typed PHP/PHAR/extensions, one-use consumed before probe, actual isolated native validate/platform, immutable pair, current drift blocks, historic observation/replay verified; no extra runtime consent, no production gate"
            );
        });
        assert!(!bound_fixture_active());
        assert_eq!(
            intent::runtime_preview(&store, "psrfixture", &intent_id).unwrap(),
            old
        );
        assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
    }
}
