//! Shell-free installed-manager candidate resolver for the narrow exact-pin
//! direct-only intent. No CLI/MCP endpoint calls this yet. User-installed
//! runtime trust, real validation and reviewed apply remain separate gates.
use super::{
    Adapter, Proofs, Review,
    intent::{self, Intent},
    pair, record_bound_review, snapshot,
};
use crate::{
    Result,
    alternative_node::upgrade as alt,
    composer, composer_update, npm,
    registry::{PackagistRegistry, PublicRegistry},
    repository,
    state::Store,
    upgrade_pnpm,
};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;
#[cfg(test)]
pub(crate) mod composer_fixture;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod composer_runtime_linux;

const IO_LIMIT: usize = 2 * 1024 * 1024;
const REGISTRY: &str = "https://registry.npmjs.org/";
struct Runtime {
    exe: PathBuf,
    entry: Option<PathBuf>,
    adapter: Adapter,
    version: String,
}
/// Read-only identity of the exact *installed* local runtime. It does not
/// assert that its publisher is verified or that running it is sandboxed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeIdentity {
    pub adapter: Adapter,
    pub expected_version: String,
    pub executable: PathBuf,
    pub executable_sha256: String,
    pub entry: Option<PathBuf>,
    pub entry_sha256: Option<String>,
    pub bundle_root: Option<PathBuf>,
    pub bundle_sha256: Option<String>,
    pub bundle_files: usize,
    // Dormant typed local Composer identity; absent fields preserve old Node
    // serialization/fingerprint and no production capability is enabled.
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composer_runtime: Option<composer_runtime_linux::RuntimeProfileIdentity>,
}
impl RuntimeIdentity {
    pub fn fingerprint(&self) -> Result<String> {
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        if self.composer_runtime.is_some() && self.adapter != Adapter::ComposerRoot {
            return Err("Composer runtime identity cannot qualify another adapter".into());
        }
        Ok(crate::scan::hash(&serde_json::to_vec(self)?))
    }
}

/// Reject network/device/drive-relative and ADS spellings before *any* path IO.
/// On Windows a drive-letter path may still be mapped: the production portal
/// must remain closed until independent local fixed-drive verification exists.
#[cfg(windows)]
fn unsafe_windows_component(name: &str) -> bool {
    if name.is_empty() || name.ends_with(['.', ' ']) || name.contains(':') {
        return true;
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    ["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}
fn lexical_runtime_path(path: &Path) -> bool {
    #[cfg(not(windows))]
    {
        path.is_absolute()
    }
    #[cfg(windows)]
    {
        if !path.is_absolute() {
            return false;
        }
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
        {
            return false;
        }
        if path.components().any(|c| {
            matches!(c, Component::ParentDir)
                || matches!(c,Component::Normal(n) if unsafe_windows_component(&n.to_string_lossy()))
        }) {
            return false;
        }
        true
    }
}
fn redirected(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}
/// Never traverse a Windows junction/reparse component via canonicalize.
/// Does not prove drive type; no production caller permitted yet.
fn safe_runtime_components(path: &Path) -> Result<()> {
    if !lexical_runtime_path(path) {
        return Err("Unsupported nonlocal or redirected runtime path".into());
    }
    #[cfg(windows)]
    {
        use std::path::Component;
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component.as_os_str());
            if matches!(component, Component::Normal(_))
                && redirected(&fs::symlink_metadata(&current)?)
            {
                return Err("Redirected runtime path component".into());
            }
        }
    }
    Ok(())
}
fn regular(path: &Path, repo: &Path) -> Option<PathBuf> {
    safe_runtime_components(path).ok()?;
    #[cfg(target_os = "linux")]
    let p = super::local_runtime_linux::LocalMounts::load()
        .ok()?
        .resolve_regular(path)
        .ok()?;
    #[cfg(not(target_os = "linux"))]
    let p = dunce::canonicalize(path).ok()?;
    safe_runtime_components(&p).ok()?;
    let m = fs::symlink_metadata(&p).ok()?;
    if p.starts_with(repo) || !m.is_file() || redirected(&m) {
        return None;
    }
    Some(p)
}
fn dirs() -> Result<Vec<PathBuf>> {
    Ok(
        env::split_paths(&env::var_os("PATH").ok_or("Installed runtime PATH unavailable")?)
            .filter(|p| lexical_runtime_path(p))
            .collect(),
    )
}
fn find_named(paths: &[PathBuf], repo: &Path, name: &str) -> Result<PathBuf> {
    paths
        .iter()
        .find_map(|p| regular(&p.join(name), repo))
        .ok_or_else(|| {
            "Required installed executable not found on a supported local path; no bootstrap/install performed".into()
        })
}
fn js_entry(paths: &[PathBuf], repo: &Path, manager: &str, entry: &str) -> Result<PathBuf> {
    for dir in paths {
        let candidates = [
            dir.join("node_modules")
                .join(manager)
                .join("bin")
                .join(entry),
            dir.join("../lib/node_modules")
                .join(manager)
                .join("bin")
                .join(entry),
            dir.join("../share/nodejs")
                .join(manager)
                .join("bin")
                .join(entry),
            dir.join(if manager == "@yarnpkg/cli-dist" {
                "yarn"
            } else {
                manager
            }),
        ];
        for p in candidates {
            if let Some(path) =
                regular(&p, repo).filter(|p| p.file_name().is_some_and(|f| f == entry))
            {
                return Ok(path);
            }
        }
    }
    Err(
        "Installed direct package-manager entrypoint not found; Corepack/shims are not executed"
            .into(),
    )
}
fn manifest_pin(m: &[u8], adapter: Adapter) -> Result<String> {
    if adapter == Adapter::ComposerRoot {
        return Ok("2.11.4".into());
    }
    let value = upgrade_pnpm::strict_json(m)?;
    let pin = value
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .ok_or("Exact manager pin required")?;
    let (prefix, major) = match adapter {
        Adapter::PnpmV9 => ("pnpm@", 9),
        Adapter::YarnClassic => ("yarn@", 1),
        Adapter::YarnBerry => ("yarn@", 4),
        Adapter::BunText => ("bun@", 1),
        _ => unreachable!(),
    };
    let version = pin
        .strip_prefix(prefix)
        .and_then(npm::stable)
        .filter(|v| v.major == major && pin == format!("{prefix}{v}"))
        .ok_or("Unsupported exact manager pin")?;
    if adapter == Adapter::YarnBerry && pin != "yarn@4.19.0" {
        return Err("Exact Berry 4.19 runtime pin required".into());
    }
    Ok(version.to_string())
}
impl Runtime {
    fn discover(intent: &Intent, m: &[u8]) -> Result<Self> {
        #[cfg(test)]
        if intent.target.adapter == Adapter::ComposerRoot && composer_fixture::approved() {
            return composer_fixture::discover(intent);
        }
        let paths = dirs()?;
        let repo = &intent.scope.repo;
        let adapter = intent.target.adapter;
        let version = manifest_pin(m, adapter)?;
        let (exe, entry) = match adapter {
            Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::YarnBerry => {
                let exe = find_named(
                    &paths,
                    repo,
                    if cfg!(windows) { "node.exe" } else { "node" },
                )?;
                let (manager, entry) = if adapter == Adapter::PnpmV9 {
                    ("pnpm", "pnpm.cjs")
                } else if adapter == Adapter::YarnBerry {
                    ("@yarnpkg/cli-dist", "yarn.js")
                } else {
                    ("yarn", "yarn.js")
                };
                (exe, Some(js_entry(&paths, repo, manager, entry)?))
            }
            Adapter::BunText => (
                find_named(&paths, repo, if cfg!(windows) { "bun.exe" } else { "bun" })?,
                None,
            ),
            Adapter::ComposerRoot => {
                let php = find_named(&paths, repo, if cfg!(windows) { "php.exe" } else { "php" })?;
                let entry = paths
                    .iter()
                    .find_map(|p| {
                        regular(&p.join("composer.phar"), repo).or_else(|| {
                            if cfg!(windows) {
                                None
                            } else {
                                regular(&p.join("composer"), repo)
                            }
                        })
                    })
                    .ok_or("Installed Composer PHAR/CLI not found")?;
                (php, Some(entry))
            }
        };
        if matches!(
            adapter,
            Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::YarnBerry
        ) {
            let root = entry
                .as_ref()
                .and_then(|p| p.parent())
                .and_then(Path::parent)
                .ok_or("Missing manager distribution root")?;
            if root.starts_with(repo) || repo.starts_with(root) {
                return Err(
                    "Manager distribution must not be inside or contain selected repository".into(),
                );
            }
        }
        Ok(Self {
            exe,
            entry,
            adapter,
            version,
        })
    }
    fn env(&self, job: &Path) -> Result<BTreeMap<OsString, OsString>> {
        let mut e = BTreeMap::new();
        let home = job.join("home");
        let cache = job.join("cache");
        let temp = job.join("tmp");
        for d in [&home, &cache, &temp] {
            fs::create_dir(d)?;
        }
        let user_config = home.join("npmrc");
        let global_config = home.join("global-npmrc");
        fs::write(&user_config, b"")?;
        fs::write(&global_config, b"")?;
        for k in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "COMPOSER_HOME",
        ] {
            e.insert(k.into(), home.as_os_str().to_owned());
        }
        for k in ["TEMP", "TMP", "TMPDIR"] {
            e.insert(k.into(), temp.as_os_str().to_owned());
        }
        for k in [
            "npm_config_cache",
            "YARN_CACHE_FOLDER",
            "BUN_INSTALL_CACHE_DIR",
            "COMPOSER_CACHE_DIR",
        ] {
            e.insert(k.into(), cache.as_os_str().to_owned());
        }
        e.insert(
            "npm_config_userconfig".into(),
            user_config.as_os_str().to_owned(),
        );
        e.insert(
            "npm_config_globalconfig".into(),
            global_config.as_os_str().to_owned(),
        );
        for (k, v) in [
            ("CI", "true"),
            ("npm_config_registry", REGISTRY),
            ("npm_config_ignore_scripts", "true"),
            ("npm_config_audit", "false"),
            ("npm_config_fund", "false"),
            ("npm_config_update_notifier", "false"),
            ("YARN_IGNORE_SCRIPTS", "true"),
            ("YARN_ENABLE_TELEMETRY", "0"),
            ("BUN_TELEMETRY_DISABLED", "1"),
            ("DO_NOT_TRACK", "1"),
            ("COREPACK_ENABLE_NETWORK", "0"),
            ("COMPOSER_NO_INTERACTION", "1"),
        ] {
            e.insert(k.into(), v.into());
        }
        let mut path = vec![
            self.exe
                .parent()
                .ok_or("Runtime parent missing")?
                .to_owned(),
        ];
        if cfg!(windows) {
            if let Some(root) = env::var_os("SystemRoot")
                .map(PathBuf::from)
                .filter(|v| v.is_absolute())
            {
                path.push(root.join("System32"));
                e.insert("SystemRoot".into(), root.as_os_str().to_owned());
                e.insert("WINDIR".into(), root.into_os_string());
            }
        } else {
            path.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
        }
        e.insert("PATH".into(), env::join_paths(path)?);
        #[cfg(test)]
        if composer_fixture::is_runtime(self) {
            composer_fixture::add_env(&mut e);
        }
        // Intentionally no inherited proxy, registry configuration, tokens,
        // environment credentials, project NODE_OPTIONS or package hooks.
        Ok(e)
    }
    fn command(
        &self,
        cwd: &Path,
        args: &[String],
        env: &BTreeMap<OsString, OsString>,
        limit: Duration,
    ) -> Result<(Option<i32>, Vec<u8>)> {
        let mut command = Command::new(&self.exe);
        #[cfg(test)]
        if composer_fixture::is_runtime(self) {
            composer_fixture::add_command(&mut command);
        }
        if let Some(entry) = &self.entry {
            command.arg(entry);
        }
        command
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn()?;
        let stdout = child.stdout.take().ok_or("Missing manager stdout")?;
        let stderr = child.stderr.take().ok_or("Missing manager stderr")?;
        let out = thread::spawn(move || repository::bounded(stdout, IO_LIMIT));
        let err = thread::spawn(move || repository::bounded(stderr, IO_LIMIT));
        let status = match child.wait_timeout(limit)? {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Manager command exceeded time limit".into());
            }
        };
        let stdout = out.join().map_err(|_| "Manager stdout reader failed")??;
        let _stderr = err
            .join()
            .map_err(|_| "Manager diagnostic reader failed")??;
        #[cfg(test)]
        if composer_fixture::is_runtime(self) && status.code() != Some(0) {
            eprintln!(
                "composer synthetic diagnostic: {}",
                String::from_utf8_lossy(&_stderr)
                    .chars()
                    .take(600)
                    .collect::<String>()
            );
        }
        Ok((status.code(), stdout))
    }
    fn verify_version(&self, cwd: &Path, env: &BTreeMap<OsString, OsString>) -> Result<()> {
        let (code, bytes) =
            self.command(cwd, &["--version".into()], env, Duration::from_secs(15))?;
        let text = String::from_utf8(bytes)?;
        let matches = if self.adapter == Adapter::ComposerRoot {
            text.split_whitespace()
                .collect::<Vec<_>>()
                .windows(3)
                .any(|w| w[0] == "Composer" && w[1] == "version" && w[2] == self.version)
        } else {
            text.trim() == self.version
        };
        #[cfg(test)]
        if composer_fixture::is_runtime(self) {
            composer_fixture::verify_php(self, cwd, env)?;
        }
        if code != Some(0) || !matches {
            return Err("Installed manager version does not match qualified exact pin".into());
        }
        Ok(())
    }
    fn resolve_args(&self, intent: &Intent) -> Vec<String> {
        #[cfg(test)]
        if composer_fixture::is_runtime(self) {
            return [
                "update",
                "psr/log",
                "--with-dependencies",
                "--minimal-changes",
                "--no-install",
                "--no-plugins",
                "--no-scripts",
                "--no-interaction",
                "--no-progress",
                "--no-audit",
            ]
            .map(str::to_owned)
            .to_vec();
        }
        match self.adapter {
            Adapter::PnpmV9 => [
                "update",
                "--save-exact",
                "--lockfile-only",
                "--ignore-scripts",
                "--ignore-pnpmfile",
                "--registry=https://registry.npmjs.org/",
                "--reporter=append-only",
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(
                intent
                    .changes
                    .iter()
                    .map(|c| format!("{}@{}", c.name, c.target)),
            )
            .collect(),
            Adapter::YarnClassic => [
                "upgrade",
                "--exact",
                "--ignore-scripts",
                "--non-interactive",
                "--no-default-rc",
                "--registry",
                REGISTRY,
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(
                intent
                    .changes
                    .iter()
                    .map(|c| format!("{}@{}", c.name, c.target)),
            )
            .collect(),
            Adapter::YarnBerry => ["up", "--exact", "--mode=skip-build"]
                .into_iter()
                .map(str::to_owned)
                .chain(
                    intent
                        .changes
                        .iter()
                        .map(|c| format!("{}@{}", c.name, c.target)),
                )
                .collect(),
            Adapter::BunText => [
                "update",
                "--exact",
                "--lockfile-only",
                "--ignore-scripts",
                "--registry",
                REGISTRY,
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(
                intent
                    .changes
                    .iter()
                    .map(|c| format!("{}@{}", c.name, c.target)),
            )
            .collect(),
            Adapter::ComposerRoot => [
                "update",
                "--no-install",
                "--no-plugins",
                "--no-scripts",
                "--no-interaction",
                "--no-progress",
                "--prefer-dist",
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(intent.changes.iter().map(|c| c.name.clone()))
            .collect(),
        }
    }
}
enum OwnedProofs {
    Pnpm(upgrade_pnpm::Catalog),
    Composer(composer::FixtureCatalog),
    Yarn(alt::PublicProofs),
    Berry(super::berry::BerryBundle),
    Bun(alt::PublicProofs),
}
impl OwnedProofs {
    fn borrowed(&self) -> Proofs<'_> {
        match self {
            Self::Pnpm(p) => Proofs::Pnpm(p),
            Self::Composer(p) => Proofs::Composer(p),
            Self::Yarn(p) => Proofs::YarnClassic(p),
            Self::Berry(p) => Proofs::YarnBerry(p),
            Self::Bun(p) => Proofs::BunText(p),
        }
    }
    fn authenticated_direct_only(intent: &Intent) -> Result<Self> {
        if intent.target.adapter == Adapter::YarnBerry {
            return Err(
                "Berry requires the separate independently verified archive-bound route".into(),
            );
        }
        if intent.public_versions.len() > 40 {
            return Err("Initial exact-pin public proof budget is at most 40 versions".into());
        }
        if intent.target.adapter == Adapter::ComposerRoot {
            let registry = PackagistRegistry::default();
            let mut catalog = composer::FixtureCatalog::new();
            for v in &intent.public_versions {
                if !catalog.contains_key(&v.name) {
                    catalog.insert(
                        v.name.clone(),
                        registry
                            .fetch(&v.name)
                            .map_err(|_| "Authorized exact Packagist proof unavailable")?,
                    );
                }
                let release =
                    composer::upgrade_public_release(&v.name, &v.version, &catalog[&v.name])
                        .ok_or("Exact public Composer release unavailable")?;
                if release
                    .get("require")
                    .and_then(serde_json::Value::as_object)
                    .is_some_and(|deps| deps.keys().any(|n| !composer::upgrade_platform(n)))
                {
                    return Err("Initial resolver supports direct-only Composer packages with platform requirements, not transitive package graph".into());
                }
            }
            return Ok(Self::Composer(catalog));
        }
        let registry = PublicRegistry::default();
        let mut catalog = upgrade_pnpm::Catalog::new();
        let mut alternate = alt::PublicProofs::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        for v in &intent.public_versions {
            if deadline.saturating_duration_since(std::time::Instant::now())
                < Duration::from_secs(20)
            {
                return Err("Exact public registry proof budget reached".into());
            }
            let metadata = registry
                .fetch_exact_release(&v.name, &v.version)
                .map_err(|_| "Authorized exact public npm proof unavailable")?;
            let proof = alt::PublicProof::from_exact_metadata(&v.name, &v.version, &metadata)?;
            if proof.unsupported_resolution_features || !proof.dependencies.is_empty() {
                return Err("Initial resolver supports exact-pinned direct-only packages; transitive/peer/optional/lifecycle/platform graph is report-only".into());
            }
            catalog.insert(format!("{}@{}", v.name, v.version), metadata);
            alternate.insert((v.name.clone(), v.version.clone()), proof);
        }
        Ok(match intent.target.adapter {
            Adapter::PnpmV9 => Self::Pnpm(catalog),
            Adapter::YarnClassic => Self::Yarn(alternate),
            Adapter::BunText => Self::Bun(alternate),
            _ => unreachable!(),
        })
    }
    fn prepare_manifest(&self, m: &[u8], l: &[u8], intent: &Intent) -> Result<Vec<u8>> {
        match self {
            Self::Pnpm(p) => upgrade_pnpm::prepare_manifest(m, l, &intent.changes, p),
            Self::Composer(p) => composer_update::prepare_manifest(m, l, &intent.changes, p),
            Self::Yarn(p) => {
                alt::prepare_verified_manifest(m, l, &intent.changes, alt::Manager::Yarn, p)
            }
            Self::Berry(p) => p.prepare(m, l, &intent.changes),
            Self::Bun(p) => {
                alt::prepare_verified_manifest(m, l, &intent.changes, alt::Manager::Bun, p)
            }
        }
    }
}
fn fingerprint_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    if !lexical_runtime_path(path) {
        return Err("Unsupported nonlocal runtime identity path".into());
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || redirected(&meta)
        || meta.len() > 256 * 1024 * 1024
        || dunce::canonicalize(path)? != path
    {
        return Err("Unsafe or oversized installed runtime identity file".into());
    }
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut count = 0u64;
    let mut bytes = [0u8; 65536];
    loop {
        let n = f.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > meta.len() {
            return Err("Runtime identity file changed while reading".into());
        }
        hasher.update(&bytes[..n]);
    }
    if count != meta.len() {
        return Err("Runtime identity file changed while reading".into());
    }
    Ok(format!("{:x}", hasher.finalize()))
}
/// Hash the whole direct JavaScript manager distribution, not merely the
/// entrypoint which may import editable modules. No symlinks/redirects,
/// portable relative paths and bounded file count/bytes.
fn bundle_fingerprint(root: &Path, manager: &str, version: &str) -> Result<(String, usize)> {
    safe_runtime_components(root)?;
    let root = dunce::canonicalize(root)?;
    safe_runtime_components(&root)?;
    let package = root.join("package.json");
    let metadata = fs::symlink_metadata(&package)?;
    if !metadata.is_file()
        || redirected(&metadata)
        || metadata.len() > 1024 * 1024
        || dunce::canonicalize(&package)? != package
    {
        return Err("Unsafe manager package identity".into());
    }
    let manifest = upgrade_pnpm::strict_json(&fs::read(&package)?)?;
    if manifest.get("name").and_then(serde_json::Value::as_str) != Some(manager)
        || manifest.get("version").and_then(serde_json::Value::as_str) != Some(version)
    {
        return Err("Installed manager bundle does not match exact manifest pin".into());
    }
    let mut todo = vec![root.clone()];
    let mut files = BTreeMap::new();
    let mut directories = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0u64;
    let mut count = 0usize;
    while let Some(dir) = todo.pop() {
        for item in fs::read_dir(&dir)? {
            let item = item?;
            let path = item.path();
            let meta = fs::symlink_metadata(&path)?;
            let name = item.file_name();
            if name.to_str().is_some_and(|n| {
                let n = n.to_ascii_lowercase();
                n.starts_with(".env.")
                    || matches!(
                        n.as_str(),
                        ".git" | ".env" | ".npmrc" | "auth.json" | ".auth.json"
                    )
            }) {
                return Err("Installed manager distribution contains development or credential configuration; use clean official installation".into());
            }
            count += 1;
            if count > 20000 {
                return Err("Installed manager bundle entry limit".into());
            }
            if redirected(&meta)
                || !lexical_runtime_path(&path)
                || dunce::canonicalize(&path)? != path
            {
                return Err("Installed manager bundle contains redirected entry".into());
            }
            let relative = path
                .strip_prefix(&root)?
                .iter()
                .map(|x| {
                    x.to_str()
                        .filter(|v| !v.is_empty() && !v.contains(['/', '\\', ':']))
                        .ok_or("Nonportable manager bundle path")
                })
                .collect::<std::result::Result<Vec<_>, _>>()?
                .join("/");
            if relative.len() > 1024 || !seen.insert(relative.to_lowercase()) {
                return Err("Ambiguous manager bundle path".into());
            }
            if meta.is_dir() {
                directories.insert(relative);
                todo.push(path);
                continue;
            }
            if !meta.is_file() {
                return Err("Irregular manager bundle entry".into());
            }
            total = total
                .checked_add(meta.len())
                .ok_or("Manager bundle byte overflow")?;
            if total > 256 * 1024 * 1024 {
                return Err("Installed manager bundle size limit".into());
            }
            files.insert(relative, (meta.len(), fingerprint_file(&path)?));
        }
    }
    if files.is_empty() {
        return Err("Empty installed manager bundle".into());
    }
    let count = files.len();
    Ok((
        crate::scan::hash(&serde_json::to_vec(&(files, directories))?),
        count,
    ))
}
impl Runtime {
    fn identity(&self) -> Result<RuntimeIdentity> {
        #[cfg(target_os = "linux")]
        let local_mounts = {
            let mounts = super::local_runtime_linux::LocalMounts::load()?;
            if mounts.resolve_regular(&self.exe)? != self.exe {
                return Err("Installed executable local path changed".into());
            }
            if let Some(entry) = self.entry.as_ref()
                && mounts.resolve_regular(entry)? != *entry
            {
                return Err("Installed manager entry local path changed".into());
            }
            mounts
        };
        let executable_sha256 = fingerprint_file(&self.exe)?;
        let entry_sha256 = self
            .entry
            .as_ref()
            .map(|p| fingerprint_file(p))
            .transpose()?;
        let (bundle_root, bundle_sha256, bundle_files) = match self.adapter {
            Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::YarnBerry => {
                let manager = if self.adapter == Adapter::PnpmV9 {
                    "pnpm"
                } else if self.adapter == Adapter::YarnBerry {
                    "@yarnpkg/cli-dist"
                } else {
                    "yarn"
                };
                let expected = if self.adapter == Adapter::PnpmV9 {
                    "pnpm.cjs"
                } else {
                    "yarn.js"
                };
                let entry = self
                    .entry
                    .as_ref()
                    .ok_or("Missing direct JavaScript manager entry")?;
                let root = entry
                    .parent()
                    .and_then(Path::parent)
                    .ok_or("Missing manager distribution root")?;
                if entry != &root.join("bin").join(expected) {
                    return Err("Unexpected manager distribution layout".into());
                }
                #[cfg(target_os = "linux")]
                if local_mounts.resolve_bundle(root)? != root {
                    return Err("Installed manager bundle local path changed".into());
                }
                let (hash, count) = bundle_fingerprint(root, manager, &self.version)?;
                (Some(root.to_owned()), Some(hash), count)
            }
            #[cfg(test)]
            Adapter::ComposerRoot if composer_fixture::is_runtime(self) => {
                composer_fixture::bundle()?
            }
            _ => (None, None, 0),
        };
        Ok(RuntimeIdentity {
            adapter: self.adapter,
            expected_version: self.version.clone(),
            executable: self.exe.clone(),
            executable_sha256,
            entry: self.entry.clone(),
            entry_sha256,
            bundle_root,
            bundle_sha256,
            bundle_files,
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            composer_runtime: None,
        })
    }
    fn fingerprint(&self) -> Result<String> {
        self.identity()?.fingerprint()
    }

    fn frozen_args(&self) -> Result<Vec<String>> {
        Ok(match self.adapter {
            Adapter::PnpmV9 => [
                "install",
                "--frozen-lockfile",
                "--ignore-scripts",
                "--ignore-pnpmfile",
                "--registry=https://registry.npmjs.org/",
                "--reporter=append-only",
            ]
            .map(str::to_owned)
            .to_vec(),
            Adapter::YarnClassic => [
                "install",
                "--frozen-lockfile",
                "--ignore-scripts",
                "--non-interactive",
                "--registry",
                REGISTRY,
            ]
            .map(str::to_owned)
            .to_vec(),
            Adapter::YarnBerry => [
                "install",
                "--immutable",
                "--immutable-cache",
                "--mode=skip-build",
            ]
            .map(str::to_owned)
            .to_vec(),
            Adapter::BunText => [
                "install",
                "--frozen-lockfile",
                "--ignore-scripts",
                "--registry",
                REGISTRY,
            ]
            .map(str::to_owned)
            .to_vec(),
            Adapter::ComposerRoot => return Err(
                "Composer archive install proof and real trusted validation are still unqualified"
                    .into(),
            ),
        })
    }
}
fn checks(manifest: &[u8]) -> Result<Vec<String>> {
    let value = upgrade_pnpm::strict_json(manifest)?;
    let scripts = value
        .get("scripts")
        .and_then(serde_json::Value::as_object)
        .ok_or("No explicit trusted project scripts available; safe apply blocked")?;
    let mut out = Vec::new();
    for name in ["test", "typecheck", "lint", "build"] {
        if let Some(script) = scripts.get(name) {
            if script
                .as_str()
                .is_none_or(|s| s.trim().is_empty() || s.len() > 10000)
                || scripts.contains_key(&format!("pre{name}"))
                || scripts.contains_key(&format!("post{name}"))
            {
                return Err("Unsupported or implicit pre/post project check; narrow trusted validation blocked".into());
            }
            out.push(name.to_owned());
        }
    }
    if out.is_empty() {
        return Err(
            "No supported trusted test/typecheck/lint/build script; safe apply blocked".into(),
        );
    }
    Ok(out)
}
fn inventory(scope: &repository::Scope, root: &Path) -> Result<BTreeMap<String, String>> {
    crate::snapshot::tracked_paths(scope)?
        .into_iter()
        .map(|relative| {
            let bytes = regular_bytes(&root.join(&relative))?;
            Ok((relative, crate::scan::hash(&bytes)))
        })
        .collect()
}
/// This routing injection compiles only into test binaries. Production always
/// uses Direct and never inherits host proxy or external proof files.
enum ResolveRouting {
    Direct,
    #[cfg(test)]
    SyntheticComposer {
        catalog: composer::FixtureCatalog,
    },
    #[cfg(test)]
    SyntheticCloud {
        catalog: upgrade_pnpm::Catalog,
        proxy: Option<String>,
        ca: Option<PathBuf>,
    },
    #[cfg(test)]
    SyntheticBerry {
        bundle: super::berry::BerryBundle,
        proxy: Option<String>,
        ca: Option<PathBuf>,
    },
}
impl ResolveRouting {
    fn proofs(&self, plan: &Intent) -> Result<OwnedProofs> {
        match self {
            Self::Direct => OwnedProofs::authenticated_direct_only(plan),
            #[cfg(test)]
            Self::SyntheticBerry { bundle, .. } => {
                if !cfg!(target_os = "linux")
                    || env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() != Ok("1")
                    || plan.target.adapter != Adapter::YarnBerry
                {
                    return Err("Exact approved cloud Berry fixture only".into());
                }
                let required: std::collections::BTreeSet<_> = plan
                    .public_versions
                    .iter()
                    .map(|v| format!("{}@{}", v.name, v.version))
                    .collect();
                if required
                    != [
                        "escape-string-regexp@4.0.0",
                        "is-number@6.0.0",
                        "is-number@7.0.0",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
                {
                    return Err("Unexpected Berry synthetic package scope".into());
                }
                Ok(OwnedProofs::Berry(bundle.clone()))
            }
            #[cfg(test)]
            Self::SyntheticComposer { catalog } => composer_fixture::catalog(plan, catalog),
            #[cfg(test)]
            Self::SyntheticCloud { catalog, .. } => {
                if !cfg!(target_os = "linux")
                    || env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() != Ok("1")
                {
                    return Err("Exact approved cloud synthetic fixture only".into());
                }
                let required: std::collections::BTreeSet<_> = plan
                    .public_versions
                    .iter()
                    .map(|v| format!("{}@{}", v.name, v.version))
                    .collect();
                let allowed = [
                    "escape-string-regexp@4.0.0",
                    "is-number@6.0.0",
                    "is-number@7.0.0",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect();
                if required != allowed
                    || catalog
                        .keys()
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        != required
                {
                    return Err("Unexpected synthetic public fixture package".into());
                }
                let mut alternate = alt::PublicProofs::new();
                for v in &plan.public_versions {
                    let data = &catalog[&format!("{}@{}", v.name, v.version)];
                    let proof = alt::PublicProof::from_exact_metadata(&v.name, &v.version, data)?;
                    if proof.unsupported_resolution_features || !proof.dependencies.is_empty() {
                        return Err("Unsupported synthetic public release".into());
                    }
                    alternate.insert((v.name.clone(), v.version.clone()), proof);
                }
                Ok(match plan.target.adapter {
                    Adapter::PnpmV9 => OwnedProofs::Pnpm(catalog.clone()),
                    Adapter::YarnClassic => OwnedProofs::Yarn(alternate),
                    Adapter::BunText => OwnedProofs::Bun(alternate),
                    _ => return Err("Synthetic fixture not approved for this adapter".into()),
                })
            }
        }
    }
    fn add_test_env(&self, _env: &mut BTreeMap<OsString, OsString>) -> Result<()> {
        match self {
            Self::Direct => Ok(()),
            #[cfg(test)]
            Self::SyntheticComposer { .. } => Ok(()),
            #[cfg(test)]
            Self::SyntheticCloud { proxy, ca, .. } | Self::SyntheticBerry { proxy, ca, .. } => {
                if let Some(raw) = proxy {
                    let u = url::Url::parse(raw)?;
                    if !matches!(u.scheme(), "http" | "https")
                        || !matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                        || u.port().is_none()
                        || !u.username().is_empty()
                        || u.password().is_some()
                        || u.query().is_some()
                        || u.fragment().is_some()
                        || u.path() != "/"
                    {
                        return Err(
                            "Only explicit credential-free cloud loopback test proxy allowed"
                                .into(),
                        );
                    }
                    for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                        _env.insert(k.into(), raw.into());
                    }
                }
                if let Some(path) = ca {
                    let meta = fs::metadata(path)?;
                    if !path.is_absolute() || !meta.is_file() || meta.len() > 1024 * 1024 {
                        return Err("Invalid cloud synthetic CA file".into());
                    }
                    for k in ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CURL_CA_BUNDLE"] {
                        _env.insert(k.into(), path.as_os_str().to_owned());
                    }
                }
                Ok(())
            }
        }
    }
}
fn berry_env(cwd: &Path, env: &mut BTreeMap<OsString, OsString>, frozen: bool) {
    for (k, v) in [
        ("YARN_ENABLE_GLOBAL_CACHE", "false"),
        ("YARN_ENABLE_MIRROR", "true"),
        ("YARN_CHECKSUM_BEHAVIOR", "throw"),
        ("YARN_NODE_LINKER", "node-modules"),
        ("YARN_ENABLE_SCRIPTS", "false"),
        ("YARN_NPM_REGISTRY_SERVER", "https://registry.npmjs.org"),
    ] {
        env.insert(k.into(), v.into());
    }
    env.insert(
        "YARN_CACHE_FOLDER".into(),
        cwd.join(".yarn/cache").into_os_string(),
    );
    env.insert(
        "YARN_ENABLE_IMMUTABLE_INSTALLS".into(),
        if frozen { "true" } else { "false" }.into(),
    );
    env.insert(
        "YARN_ENABLE_NETWORK".into(),
        if frozen { "false" } else { "true" }.into(),
    );
    // Only present within explicitly approved synthetic test routing.
    for (from, to) in [
        ("HTTP_PROXY", "YARN_HTTP_PROXY"),
        ("HTTPS_PROXY", "YARN_HTTPS_PROXY"),
    ] {
        if let Some(v) = env.get(&OsString::from(from)).cloned() {
            env.insert(to.into(), v);
        }
    }
}
fn validate_suite(
    runtime: &Runtime,
    plan: &Intent,
    scope: &repository::Scope,
    job: &Path,
    input: ([&[u8]; 2], &OwnedProofs),
    expected_fingerprint: &str,
    routing: &ResolveRouting,
) -> Result<Vec<String>> {
    let ([manifest, lock], proofs) = input;
    fs::create_dir(job)?;
    let mut env = runtime.env(job)?;
    routing.add_test_env(&mut env)?;
    let cwd = job.join("snapshot");
    fs::create_dir(&cwd)?;
    crate::snapshot::copy(scope, &cwd)?;
    // Fresh copied files from exact committed tree; write only reviewed pair.
    fs::write(cwd.join(&plan.target.manifest_path), manifest)?;
    fs::write(cwd.join(&plan.target.lock_path), lock)?;
    if let OwnedProofs::Berry(p) = proofs {
        berry_env(&cwd, &mut env, true);
        p.stage(&cwd, manifest, lock)?;
    }
    let expected = inventory(scope, &cwd)?;
    if runtime.fingerprint()? != expected_fingerprint {
        return Err("Installed runtime identity changed before validation".into());
    }
    let (code, _) = runtime.command(
        &cwd,
        &runtime.frozen_args()?,
        &env,
        Duration::from_secs(180),
    )?;
    if code != Some(0) || inventory(scope, &cwd)? != expected {
        return Err("Frozen install failed or changed tracked snapshot files".into());
    }
    if let OwnedProofs::Berry(p) = proofs {
        p.verify_cache(&cwd, manifest, lock)?;
    }
    let mut passed = vec!["frozen_install".into()];
    let mut trusted_env = env.clone();
    // The install explicitly suppressed lifecycle scripts. This separate
    // command is only reachable after local trusted-check consent, and only
    // for explicit named scripts with no implicit pre/post declarations.
    trusted_env.remove(&OsString::from("npm_config_ignore_scripts"));
    trusted_env.remove(&OsString::from("YARN_IGNORE_SCRIPTS"));
    for name in checks(manifest)? {
        if runtime.fingerprint()? != expected_fingerprint {
            return Err("Installed runtime identity changed before trusted check".into());
        }
        let (code, _) = runtime.command(
            &cwd,
            &["run".into(), name.clone()],
            &trusted_env,
            Duration::from_secs(120),
        )?;
        if code != Some(0) || inventory(scope, &cwd)? != expected {
            return Err(format!("Trusted {name} failed or modified tracked snapshot files").into());
        }
        if let OwnedProofs::Berry(p) = proofs {
            p.verify_cache(&cwd, manifest, lock)?;
        }
        passed.push(name);
    }
    if runtime.fingerprint()? != expected_fingerprint {
        return Err("Installed runtime changed during validation".into());
    }
    Ok(passed)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredPrepared {
    schema: u32,
    review_id: String,
    token: String,
    manifest_digest: String,
    lock_digest: String,
    proof_digest: String,
    validation_id: Option<String>,
    status: String,
    note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    composer_archive_proof: Option<serde_json::Value>,
}
impl OwnedProofs {
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Pnpm(p) | Self::Composer(p) => serde_json::to_vec(p)?,
            Self::Yarn(p) | Self::Bun(p) => serde_json::to_vec(&p.iter().collect::<Vec<_>>())?,
            Self::Berry(p) => p.encode()?,
        })
    }
    fn decode(adapter: Adapter, bytes: &[u8]) -> Result<Self> {
        if adapter == Adapter::YarnBerry {
            return Ok(Self::Berry(super::berry::BerryBundle::decode(bytes)?));
        }
        let value = upgrade_pnpm::strict_json(bytes)?;
        Ok(match adapter {
            Adapter::PnpmV9 => Self::Pnpm(serde_json::from_value(value)?),
            Adapter::ComposerRoot => Self::Composer(serde_json::from_value(value)?),
            Adapter::YarnBerry => unreachable!(),
            Adapter::YarnClassic | Adapter::BunText => {
                let rows: Vec<((String, String), alt::PublicProof)> =
                    serde_json::from_value(value)?;
                let mut proofs = alt::PublicProofs::new();
                for (k, v) in rows {
                    if proofs.insert(k, v).is_some() {
                        return Err("Duplicate saved proof key".into());
                    }
                }
                if adapter == Adapter::YarnClassic {
                    Self::Yarn(proofs)
                } else {
                    Self::Bun(proofs)
                }
            }
        })
    }
}
/// Exact persisted candidate pair. It can only authorize application after
/// signed real runtime validation and a separate exact local approval.
pub struct ResolvedCandidate {
    pub id: String,
    pub review_id: String,
    pub review: Review,
    pub manifest: Vec<u8>,
    pub lock: Vec<u8>,
    pub validation_id: Option<String>,
    pub status: String,
    pub note: Option<String>,
    proofs: OwnedProofs,
    qualification: Option<super::transaction::Qualification>,
    composer_archive_proof: Option<serde_json::Value>,
}
impl ResolvedCandidate {
    pub fn candidate(&self) -> super::transaction::Candidate<'_> {
        super::transaction::Candidate {
            manifest: &self.manifest,
            lock: &self.lock,
            proofs: self.proofs.borrowed(),
        }
    }
    pub fn approve_application(&self, store: &Store, confirmation: &str) -> Result<String> {
        let v = self
            .validation_id
            .as_deref()
            .ok_or("Actual candidate validation required")?;
        let q = self
            .qualification
            .as_ref()
            .ok_or("Actual trusted runtime validation required")?;
        super::transaction::approve_candidate(
            store,
            &self.review_id,
            v,
            &self.candidate(),
            q,
            confirmation,
        )
    }
    pub fn apply_application(
        &self,
        store: &Store,
        receipt_id: &str,
        confirmation: &str,
    ) -> Result<()> {
        let q = self
            .qualification
            .as_ref()
            .ok_or("Actual trusted runtime validation required")?;
        super::transaction::apply_candidate(store, receipt_id, &self.candidate(), q, confirmation)
    }
}
fn persist(store: &Store, c: &mut ResolvedCandidate) -> Result<()> {
    let (token, _) = store.create_run_directory()?;
    let proof = c.proofs.encode()?;
    store.write_upgrade_artifact(&token, "upgrade-manifest.bin", &c.manifest)?;
    store.write_upgrade_artifact(&token, "upgrade-lock.bin", &c.lock)?;
    store.write_upgrade_artifact(&token, "upgrade-proof.json", &proof)?;
    let p = StoredPrepared {
        schema: super::SCHEMA,
        review_id: c.review_id.clone(),
        token,
        manifest_digest: crate::scan::hash(&c.manifest),
        lock_digest: crate::scan::hash(&c.lock),
        proof_digest: crate::scan::hash(&proof),
        validation_id: c.validation_id.clone(),
        status: c.status.clone(),
        note: c.note.clone(),
        composer_archive_proof: c.composer_archive_proof.clone(),
    };
    c.id = store.put(crate::state::UPGRADE_PREPARED, &p)?;
    Ok(())
}
/// Reopen the exact immutable candidate after an app restart; no registry or
/// manager invocation. Fixture validation cannot be restored as real trust.
/// Signed context only. Portal checks the selected project/branch before
/// opening candidate artifacts or probing the selected repository/runtime.
pub(super) fn prepared_scope(store: &Store, id: &str) -> Result<Review> {
    let p: StoredPrepared = store.get(crate::state::UPGRADE_PREPARED, id)?;
    let review: Review = store.get(super::REVIEWS, &p.review_id)?;
    if p.schema != super::SCHEMA || review.schema != super::SCHEMA || review.intent.is_none() {
        return Err("Invalid signed prepared scope".into());
    }
    Ok(review)
}
pub fn open_prepared(store: &Store, id: &str) -> Result<ResolvedCandidate> {
    let p: StoredPrepared = store.get(crate::state::UPGRADE_PREPARED, id)?;
    let review: Review = store.get(super::REVIEWS, &p.review_id)?;
    if p.schema != super::SCHEMA
        || review.intent.is_none()
        || !matches!(
            p.status.as_str(),
            "validated" | "not_run" | "validation_failed" | "blocked_composer_archive_provenance"
        )
        || (p.status == "validated") != p.validation_id.is_some()
    {
        return Err("Invalid prepared candidate binding".into());
    }
    let manifest = store.read_upgrade_artifact(&p.token, "upgrade-manifest.bin")?;
    let lock = store.read_upgrade_artifact(&p.token, "upgrade-lock.bin")?;
    let bytes = store.read_upgrade_artifact(&p.token, "upgrade-proof.json")?;
    if crate::scan::hash(&manifest) != p.manifest_digest
        || crate::scan::hash(&lock) != p.lock_digest
        || crate::scan::hash(&bytes) != p.proof_digest
    {
        return Err("Prepared candidate artifact integrity mismatch".into());
    }
    let proofs = OwnedProofs::decode(review.target.adapter, &bytes)?;
    if super::verify_review(store, &p.review_id, &manifest, &lock, proofs.borrowed())? != review {
        return Err("Prepared candidate review changed".into());
    }
    let qualification = p
        .validation_id
        .as_deref()
        .map(|v| super::transaction::restore_qualification(store, &p.review_id, v, &review))
        .transpose()?;
    let proof_digest = p
        .composer_archive_proof
        .as_ref()
        .map(|v| serde_json::to_vec(v).map(|b| crate::scan::hash(&b)))
        .transpose()?;
    if proof_digest.as_deref()
        != qualification
            .as_ref()
            .and_then(|q| q.archive_proof_digest())
    {
        return Err("Prepared archive proof no longer matches signed validation".into());
    }
    Ok(ResolvedCandidate {
        id: id.into(),
        review_id: p.review_id,
        review,
        manifest,
        lock,
        validation_id: p.validation_id,
        status: p.status,
        note: p.note,
        proofs,
        qualification,
        composer_archive_proof: p.composer_archive_proof,
    })
}
#[cfg(test)]
pub(super) fn fixture_persist(
    store: &Store,
    review_id: String,
    review: Review,
    manifest: Vec<u8>,
    lock: Vec<u8>,
    catalog: upgrade_pnpm::Catalog,
) -> Result<String> {
    let mut result = ResolvedCandidate {
        id: String::new(),
        review_id,
        review,
        manifest,
        lock,
        proofs: OwnedProofs::Pnpm(catalog),
        validation_id: None,
        status: "not_run".into(),
        note: None,
        qualification: None,
        composer_archive_proof: None,
    };
    persist(store, &mut result)?;
    Ok(result.id)
}

fn regular_bytes(path: &Path) -> Result<Vec<u8>> {
    crate::transaction::read_regular(path)
}
/// Actual isolated candidate resolution against explicitly approved exact
/// public package versions. Deliberately not exposed to the user-facing UI
/// until runtime validation and cross-platform acceptance are complete.
/// Inspect paths/hashes only. Never runs the manager, its version command,
/// network, scripts or bootstrap. Bind this exact identity to local consent.
pub(crate) fn preview_for_intent(plan: &Intent) -> Result<RuntimeIdentity> {
    let (scope, m, l) = snapshot(&plan.scope.repo, &plan.scope.branch, &plan.target)?;
    if scope != plan.scope || pair(&m, &l) != plan.source {
        return Err("Runtime preview source changed".into());
    }
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    if plan.target.adapter == Adapter::ComposerRoot
        && composer_runtime_linux::bound_fixture_active()
    {
        return composer_runtime_linux::preview_bound_identity(plan);
    }
    Runtime::discover(plan, &m)?.identity()
}
pub fn resolve_installed(store: &Store, prepare_receipt_id: &str) -> Result<ResolvedCandidate> {
    resolve_with(store, prepare_receipt_id, &ResolveRouting::Direct)
}
/// Only the explicitly approved Linux synthetic Node-manager portal tests can invoke
/// this routing. No production code or runtime-policy gates are changed.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn resolve_cloud_node_portal_fixture(
    store: &Store,
    prepare_receipt_id: &str,
) -> Result<ResolvedCandidate> {
    if env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() != Ok("1") {
        return Err("Exact approved cloud synthetic fixture only".into());
    }
    let catalog: upgrade_pnpm::Catalog = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/runtime-node-2026-12-24/proofs.json"
    ))?;
    let routing = ResolveRouting::SyntheticCloud {
        catalog,
        proxy: env::var("BRANCHMINT_SYNTHETIC_PROXY").ok(),
        ca: env::var_os("BRANCHMINT_SYNTHETIC_CA").map(PathBuf::from),
    };
    resolve_with(store, prepare_receipt_id, &routing)
}
/// Exact captured archive-bound Berry fixture; never available in production.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn resolve_cloud_berry_portal_fixture(
    store: &Store,
    prepare_receipt_id: &str,
) -> Result<ResolvedCandidate> {
    if env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() != Ok("1") {
        return Err("Exact approved cloud Berry fixture only".into());
    }
    let catalog: upgrade_pnpm::Catalog = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/runtime-node-2026-12-24/proofs.json"
    ))?;
    let archive = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ap/berry");
    let bundle = super::berry::BerryBundle::captured(&archive, &catalog)?;
    let routing = ResolveRouting::SyntheticBerry {
        bundle,
        proxy: env::var("BRANCHMINT_SYNTHETIC_PROXY").ok(),
        ca: env::var_os("BRANCHMINT_SYNTHETIC_CA").map(PathBuf::from),
    };
    resolve_with(store, prepare_receipt_id, &routing)
}

/// Exact consumed public consent must cover every original and target direct
/// leaf; structural scope is checked before runtime invocation or network.
type BerryKeys = std::collections::BTreeSet<(String, String)>;
type DirectBerryScope = (BerryKeys, BerryKeys, Vec<(String, String)>);
fn direct_berry_scope(plan: &Intent, m: &[u8], l: &[u8]) -> Result<DirectBerryScope> {
    let (before, after) = alt::berry_resolver_scope(m, l, &plan.changes)?;
    let union = before.union(&after).cloned().collect::<BerryKeys>();
    let signed = plan
        .public_versions
        .iter()
        .map(|v| (v.name.clone(), v.version.clone()))
        .collect::<BerryKeys>();
    if plan.target.adapter != Adapter::YarnBerry
        || plan.public_versions.len() != union.len()
        || signed != union
    {
        return Err(
            "Berry signed exact public version scope differs from direct source/target union"
                .into(),
        );
    }
    Ok((before, after, union.into_iter().collect()))
}
/// Test-only application interruption using the exact persisted real candidate.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn interrupt_pnpm_portal_application_fixture(
    store: &Store,
    candidate_id: &str,
    receipt_id: &str,
    confirmation: &str,
) -> Result<()> {
    if env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref() != Ok("1") {
        return Err("Exact approved cloud synthetic fixture only".into());
    }
    let mut c = open_prepared(store, candidate_id)?;
    if c.review.target.adapter != Adapter::PnpmV9 {
        return Err("Exact approved pnpm fixture only".into());
    }
    let q = c
        .qualification
        .take()
        .ok_or("Missing real fixture qualification")?
        .interrupt_for_fixture();
    super::transaction::apply_candidate(store, receipt_id, &c.candidate(), &q, confirmation)
}
/// Test-only interruption, using the exact already persisted local Composer candidate.
#[cfg(test)]
pub(super) fn interrupt_composer_portal_application_fixture(
    store: &Store,
    candidate_id: &str,
    receipt_id: &str,
    confirmation: &str,
) -> Result<()> {
    if !composer_fixture::approved() {
        return Err("Exact approved Composer fixture only".into());
    }
    let mut c = open_prepared(store, candidate_id)?;
    if c.review.target.adapter != Adapter::ComposerRoot {
        return Err("Exact local Composer candidate required".into());
    }
    let q = c
        .qualification
        .take()
        .ok_or("Missing real Composer fixture qualification")?
        .interrupt_for_fixture();
    if q.archive_proof_digest().is_some() {
        return Err("Expected distinct local Composer mode".into());
    }
    super::transaction::apply_candidate(store, receipt_id, &c.candidate(), &q, confirmation)
}
fn resolve_with(
    store: &Store,
    prepare_receipt_id: &str,
    routing: &ResolveRouting,
) -> Result<ResolvedCandidate> {
    let consumed = intent::consume_prepare(store, prepare_receipt_id)?;
    let plan = &consumed.intent;
    // Defense in depth: even internal direct resolver callers cannot activate
    // Composer before independently reviewed production source qualification.
    if plan.target.adapter == Adapter::ComposerRoot && matches!(routing, ResolveRouting::Direct) {
        return Err("Composer direct source remains report-only; separate local trust qualification required".into());
    }
    let (scope, m, l) = snapshot(&plan.scope.repo, &plan.scope.branch, &plan.target)?;
    if scope != plan.scope || pair(&m, &l) != plan.source {
        return Err("Prepared source changed".into());
    }
    let berry_scope = if plan.target.adapter == Adapter::YarnBerry
        && matches!(routing, ResolveRouting::Direct)
    {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err("Direct Berry native route remains unsupported on this platform".into());
        }
        // This source-controlled release gate also holds at the resolver boundary.
        if !super::adapter_enabled(Adapter::YarnBerry) {
            return Err("Direct Berry remains report-only on this platform".into());
        }
        Some(direct_berry_scope(plan, &m, &l)?)
    } else {
        None
    };
    // Reject missing or stale local executable trust before any version
    // invocation, package-manager execution or external registry lookup.
    let trust = consumed.receipt.runtime_identity.as_ref().ok_or(
        "Explicit installed runtime trust required; review the exact paths and fingerprint",
    )?;
    let runtime = Runtime::discover(plan, &m)?;
    if runtime.identity()? != *trust {
        return Err("Installed runtime identity changed; review again".into());
    }
    let fingerprint = trust.fingerprint()?;
    let job = tempfile::Builder::new()
        .prefix("branchmint-additional-")
        .tempdir()?;
    let job_path = dunce::canonicalize(job.path())?;
    if job_path.starts_with(&scope.repo) {
        return Err("Unsafe isolated resolver location".into());
    }
    let mut env = runtime.env(&job_path)?;
    routing.add_test_env(&mut env)?;
    let cwd = job_path.join("resolve");
    fs::create_dir(&cwd)?;
    if plan.target.adapter == Adapter::YarnBerry {
        berry_env(&cwd, &mut env, false);
    }
    if runtime.fingerprint()? != fingerprint {
        return Err("Installed runtime changed before version check".into());
    }
    runtime.verify_version(&cwd, &env)?;
    if runtime.fingerprint()? != fingerprint {
        return Err("Installed runtime changed during version check".into());
    }
    let proofs = if berry_scope.is_some() {
        None
    } else {
        Some(routing.proofs(plan)?)
    };
    let live = if let Some((before, after, exact)) = &berry_scope {
        let sources = PublicRegistry::default().fetch_berry_sources(exact)?;
        fs::write(cwd.join(&plan.target.manifest_path), &m)?;
        fs::write(cwd.join(&plan.target.lock_path), &l)?;
        // Populate actual baseline cache under immutable lock; scripts disabled.
        if runtime.fingerprint()? != fingerprint {
            return Err("Installed runtime changed before baseline".into());
        }
        let args = ["install", "--immutable", "--mode=skip-build"].map(str::to_owned);
        let (code, _) = runtime.command(&cwd, &args, &env, Duration::from_secs(180))?;
        if code != Some(0)
            || runtime.fingerprint()? != fingerprint
            || regular_bytes(&cwd.join(&plan.target.manifest_path))? != m
            || regular_bytes(&cwd.join(&plan.target.lock_path))? != l
        {
            return Err("Direct Berry original frozen pair changed or install failed".into());
        }
        let baseline = super::berry::BerryBundle::live_phase(&sources, &cwd, &m, &l, before)?;
        Some((sources, baseline, after))
    } else {
        None
    };
    #[cfg(test)]
    if let ResolveRouting::SyntheticComposer { catalog } = routing {
        composer_fixture::configure_home(&job_path, catalog, true)?;
    }
    // Every original locked package must already have approved exact proof.
    // Direct-only proof catalog intentionally rejects any extra transitive lock.
    let manifest = if let Some(proof) = &proofs {
        proof.prepare_manifest(&m, &l, plan)?
    } else {
        m.clone()
    };
    // Each Node manager performs the exact selected update in the original
    // temporary manifest; the independent proof still validates every
    // approved target before execution and verifies its actual result.
    if matches!(
        plan.target.adapter,
        Adapter::PnpmV9 | Adapter::YarnClassic | Adapter::YarnBerry | Adapter::BunText
    ) {
        fs::write(cwd.join(&plan.target.manifest_path), &m)?;
    } else {
        fs::write(cwd.join(&plan.target.manifest_path), manifest)?;
    }
    fs::write(cwd.join(&plan.target.lock_path), &l)?;
    if runtime.fingerprint()? != fingerprint {
        return Err("Installed runtime changed before resolution".into());
    }
    let (code, _) = runtime.command(
        &cwd,
        &runtime.resolve_args(plan),
        &env,
        Duration::from_secs(180),
    )?;
    if code != Some(0) {
        return Err("Isolated package-manager resolution failed; no project files changed".into());
    }
    if runtime.fingerprint()? != fingerprint {
        return Err("Installed manager changed during resolution".into());
    }
    let manifest = regular_bytes(&cwd.join(&plan.target.manifest_path))?;
    let lock = regular_bytes(&cwd.join(&plan.target.lock_path))?;
    let proofs = if let Some((sources, baseline, after)) = live {
        let updated =
            super::berry::BerryBundle::live_phase(&sources, &cwd, &manifest, &lock, after)?;
        let bundle = baseline.combine_live(updated)?;
        // Verify signed selected declaration and all original/target source
        // archive bytes before signing candidate or running trusted checks.
        bundle.prepare(&m, &l, &plan.changes)?;
        bundle.verify(&m, &l, &manifest, &lock, &plan.changes)?;
        Some(OwnedProofs::Berry(bundle))
    } else {
        proofs
    };
    let proofs = proofs.ok_or("Missing verified package archive proof")?;
    if let OwnedProofs::Berry(p) = &proofs {
        p.verify_cache(&cwd, &manifest, &lock)?;
    }
    let (review_id, review) =
        record_bound_review(store, &consumed, &manifest, &lock, proofs.borrowed())?;
    let mut candidate = ResolvedCandidate {
        id: String::new(),
        review_id,
        review,
        manifest,
        lock,
        proofs,
        validation_id: None,
        status: "not_run".into(),
        note: None,
        qualification: None,
        composer_archive_proof: None,
    };
    if consumed.receipt.trusted_checks {
        if plan.target.adapter == Adapter::ComposerRoot {
            candidate.status = "blocked_composer_archive_provenance".into();
            candidate.note=Some("Public source/lock proof alone does not establish verified package archive and vendor/project validation".into());
            #[cfg(test)]
            if let ResolveRouting::SyntheticComposer { catalog } = routing {
                let baseline = composer_fixture::validate(
                    &runtime,
                    plan,
                    &scope,
                    &job_path.join("baseline"),
                    [&m, &l],
                    &fingerprint,
                    catalog,
                )?;
                let updated = composer_fixture::validate(
                    &runtime,
                    plan,
                    &scope,
                    &job_path.join("updated"),
                    [&candidate.manifest, &candidate.lock],
                    &fingerprint,
                    catalog,
                )?;
                let proof = serde_json::json!({"baseline":baseline,"updated":updated});
                let digest = crate::scan::hash(&serde_json::to_vec(&proof)?);
                let q = super::transaction::Qualification::verified_composer_runner(
                    &candidate.review,
                    runtime.version.clone(),
                    fingerprint.clone(),
                    baseline.checks.clone(),
                    updated.checks.clone(),
                    digest,
                )?;
                let id = super::transaction::record_validation(
                    store,
                    &candidate.review_id,
                    &candidate.candidate(),
                    &q,
                )?;
                candidate.validation_id = Some(id);
                candidate.qualification = Some(q);
                candidate.composer_archive_proof = Some(proof);
                candidate.status = "validated".into();
                candidate.note = None;
            }
        } else {
            let result = (|| -> Result<(super::transaction::Qualification, String)> {
                let baseline = validate_suite(
                    &runtime,
                    plan,
                    &scope,
                    &job_path.join("baseline"),
                    ([&m, &l], &candidate.proofs),
                    &fingerprint,
                    routing,
                )?;
                let updated = validate_suite(
                    &runtime,
                    plan,
                    &scope,
                    &job_path.join("updated"),
                    ([&candidate.manifest, &candidate.lock], &candidate.proofs),
                    &fingerprint,
                    routing,
                )?;
                let q = super::transaction::Qualification::verified_runner(
                    &candidate.review,
                    runtime.version.clone(),
                    fingerprint.clone(),
                    baseline,
                    updated,
                )?;
                let id = super::transaction::record_validation(
                    store,
                    &candidate.review_id,
                    &candidate.candidate(),
                    &q,
                )?;
                Ok((q, id))
            })();
            match result {
                Ok((q, id)) => {
                    candidate.validation_id = Some(id);
                    candidate.qualification = Some(q);
                    candidate.status = "validated".into();
                }
                Err(e) => {
                    candidate.status = "validation_failed".into();
                    candidate.note = Some(e.to_string().chars().take(400).collect());
                }
            }
        }
    }
    persist(store, &mut candidate)?;
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(windows)]
    fn runtime_rejects_unc_device_drive_relative_and_ads_before_io() {
        for raw in [
            r"\\never-contact.invalid\share\node.exe",
            r"\\?\UNC\never-contact.invalid\share\node.exe",
            r"\\.\C:\node.exe",
            r"\\?\C:\node.exe",
            r"C:node.exe",
            r"C:\node.exe:stream",
            r"C:\temp\..\node.exe",
            r"C:\temp\CON.exe",
            r"C:\temp\LPT¹.txt",
            r"C:\temp.\node.exe",
            r"C:\temp \node.exe",
        ] {
            assert!(!lexical_runtime_path(Path::new(raw)));
            assert!(regular(Path::new(raw), Path::new(r"C:\fixture")).is_none());
        }
        assert!(lexical_runtime_path(Path::new(r"C:\fixture\node.exe")));
    }
    #[test]
    fn runtime_identity_binds_canonical_executable_entry_and_imported_bundle() {
        let t = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(t.path()).unwrap();
        let exe = root.join(if cfg!(windows) { "node.exe" } else { "node" });
        fs::write(&exe, b"synthetic never executed").unwrap();
        let bundle = root.join("pnpm");
        fs::create_dir(&bundle).unwrap();
        fs::create_dir(bundle.join("bin")).unwrap();
        fs::create_dir(bundle.join("dist")).unwrap();
        let entry = bundle.join("bin/pnpm.cjs");
        let imported = bundle.join("dist/pnpm.cjs");
        fs::write(
            bundle.join("package.json"),
            br#"{"name":"pnpm","version":"9.15.9"}"#,
        )
        .unwrap();
        fs::write(&entry, b"require('../dist/pnpm.cjs')").unwrap();
        fs::write(&imported, b"original").unwrap();
        // Exercise exact cross-platform direct entry lookup; fake wrapper
        // files are never executed and absent expected package files fail.
        let path_dir = root.join("path");
        fs::create_dir(&path_dir).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        let wrapper = path_dir.join(if cfg!(windows) { "pnpm.cmd" } else { "pnpm" });
        fs::write(&wrapper, b"shim never executed").unwrap();
        assert!(js_entry(std::slice::from_ref(&path_dir), &repo, "pnpm", "pnpm.cjs").is_err());
        let pkg = path_dir.join("node_modules/pnpm/bin");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("pnpm.cjs"), b"direct entry").unwrap();
        assert_eq!(
            js_entry(std::slice::from_ref(&path_dir), &repo, "pnpm", "pnpm.cjs").unwrap(),
            pkg.join("pnpm.cjs")
        );
        let rt = Runtime {
            exe: exe.clone(),
            entry: Some(entry.clone()),
            adapter: Adapter::PnpmV9,
            version: "9.15.9".into(),
        };
        let original = rt.identity().unwrap();
        assert_eq!(original.bundle_files, 3);
        assert_eq!(original.bundle_root.as_ref(), Some(&bundle));
        assert_eq!(original.executable, exe);
        fs::write(&imported, b"modified").unwrap();
        assert_ne!(
            rt.identity().unwrap().fingerprint().unwrap(),
            original.fingerprint().unwrap()
        );
        fs::write(&imported, b"original").unwrap();
        assert_eq!(rt.identity().unwrap(), original);
        fs::write(bundle.join(".env"), b"synthetic not read").unwrap();
        assert!(rt.identity().is_err());
        fs::remove_file(bundle.join(".env")).unwrap();
        fs::write(bundle.join(".env.local"), b"synthetic not read").unwrap();
        assert!(rt.identity().is_err());
        fs::remove_file(bundle.join(".env.local")).unwrap();
        fs::create_dir(bundle.join("added-empty")).unwrap();
        assert_ne!(rt.identity().unwrap(), original);
        fs::remove_dir(bundle.join("added-empty")).unwrap();
        assert_eq!(rt.identity().unwrap(), original);
        fs::write(&exe, b"new binary").unwrap();
        assert_ne!(rt.identity().unwrap(), original);
        fs::write(
            bundle.join("package.json"),
            br#"{"name":"pnpm","version":"9.15.8"}"#,
        )
        .unwrap();
        assert!(rt.identity().is_err());
        #[cfg(unix)]
        {
            fs::write(
                bundle.join("package.json"),
                br#"{"name":"pnpm","version":"9.15.9"}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink(&exe, bundle.join("external")).unwrap();
            assert!(rt.identity().is_err());
        }
    }
    #[test]
    fn controlled_shell_free_process_uses_isolated_home_and_no_host_credential_env() {
        let t = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(t.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        let exe = find_named(
            &dirs().unwrap(),
            &repo,
            if cfg!(windows) { "node.exe" } else { "node" },
        )
        .unwrap();
        let entry = root.join("fixture.cjs");
        fs::write(&entry,b"const assert=require('node:assert/strict');const fs=require('node:fs');assert.equal(process.env.GITHUB_TOKEN,undefined);assert.equal(process.env.NODE_OPTIONS,undefined);assert.equal(process.env.COMPOSER_AUTH,undefined);assert.equal(process.env.HTTP_PROXY,undefined);assert.equal(process.env.npm_config_registry,'https://registry.npmjs.org/');assert(fs.existsSync(process.env.HOME));assert.deepEqual(process.argv.slice(2),['--version']);console.log('9.15.9');").unwrap();
        let manager = Runtime {
            exe,
            entry: Some(entry),
            adapter: Adapter::PnpmV9,
            version: "9.15.9".into(),
        };
        let job = root.join("job");
        fs::create_dir(&job).unwrap();
        let env = manager.env(&job).unwrap();
        let cwd = job.join("resolve");
        fs::create_dir(&cwd).unwrap();
        assert!(!env.contains_key(&OsString::from("HTTP_PROXY")));
        manager.verify_version(&cwd, &env).unwrap();
        assert!(regular(&repo.join("fake"), &repo).is_none());
    }
    #[test]
    #[ignore = "owner-approved cloud native synthetic runtime fixture only; actual public registry package manager test"]
    fn live_cloud_exact_pin_native_runner_pipeline() {
        assert_eq!(std::env::consts::OS, "linux");
        assert_eq!(
            env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24");
        let catalog: upgrade_pnpm::Catalog =
            serde_json::from_slice(&fs::read(root.join("proofs.json")).unwrap()).unwrap();
        let proxy = env::var("BRANCHMINT_SYNTHETIC_PROXY").ok();
        let ca = env::var_os("BRANCHMINT_SYNTHETIC_CA").map(PathBuf::from);
        let routing = ResolveRouting::SyntheticCloud { catalog, proxy, ca };
        for (adapter, manager, lock_name) in [
            (Adapter::PnpmV9, "pnpm9", "pnpm-lock.yaml"),
            (Adapter::YarnClassic, "yarn-classic", "yarn.lock"),
            (Adapter::BunText, "bun", "bun.lock"),
        ] {
            run_cloud_pipeline(adapter, manager, lock_name, &root, &routing);
        }
    }
    #[test]
    #[ignore = "owner-approved exact public synthetic Berry cloud runtime/archives only"]
    fn live_cloud_berry_archive_native_pipeline() {
        assert_eq!(std::env::consts::OS, "linux");
        assert_eq!(
            env::var("BRANCHMINT_APPROVED_SYNTHETIC_CLOUD_TEST").as_deref(),
            Ok("1")
        );
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24");
        let catalog: upgrade_pnpm::Catalog =
            serde_json::from_slice(&fs::read(root.join("proofs.json")).unwrap()).unwrap();
        let archive = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ap/berry");
        let bundle = super::super::berry::BerryBundle::captured(&archive, &catalog).unwrap();
        let routing = ResolveRouting::SyntheticBerry {
            bundle,
            proxy: env::var("BRANCHMINT_SYNTHETIC_PROXY").ok(),
            ca: env::var_os("BRANCHMINT_SYNTHETIC_CA").map(PathBuf::from),
        };
        run_cloud_pipeline(
            Adapter::YarnBerry,
            "yarn-berry",
            "yarn.lock",
            &root,
            &routing,
        );
    }
    fn run_cloud_pipeline(
        adapter: Adapter,
        manager: &str,
        lock_name: &str,
        root: &Path,
        routing: &ResolveRouting,
    ) {
        use crate::{
            approval::{self, Selection},
            composer, nuget, project,
            scan::{self, Lookup, Metadata, ScanLookups},
        };
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Synthetic"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let m = fs::read(root.join(manager).join("before-manifest.json")).unwrap();
        let l = fs::read(root.join(manager).join(format!("before-{lock_name}"))).unwrap();
        fs::write(repo.join("package.json"), &m).unwrap();
        fs::write(repo.join(lock_name), &l).unwrap();
        repository::git(&repo, &["add", "package.json", lock_name]).unwrap();
        repository::git(
            &repo,
            &["commit", "-m", "approved public synthetic fixture"],
        )
        .unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let names = vec!["is-number".into(), "escape-string-regexp".into()];
        let input = project::Input {
            id: "synthetic".into(),
            name: "Synthetic".into(),
            repo: repo.clone(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: adapter == Adapter::PnpmV9,
            allowed_scopes: if adapter == Adapter::PnpmV9 {
                names.clone()
            } else {
                vec![]
            },
            public_composer_packages: vec![],
            public_yarn_packages: if matches!(adapter, Adapter::YarnClassic | Adapter::YarnBerry) {
                names.clone()
            } else {
                vec![]
            },
            public_bun_packages: if adapter == Adapter::BunText {
                names.clone()
            } else {
                vec![]
            },
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: None,
        };
        let (binding, _) =
            project::save(&store, input, false, "REGISTER PROJECT synthetic").unwrap();
        let fetch = |name: &str| match name {
            "is-number" => Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: Some("captured verified public fixture".into()),
            }),
            "escape-string-regexp" => Ok(Metadata {
                versions: vec!["4.0.0".into()],
                latest: Some("4.0.0".into()),
                source: Some("captured verified public fixture".into()),
            }),
            _ => panic!("Unexpected synthetic package lookup"),
        };
        let lookup = || Lookup::Public {
            allowed_scopes: &names,
            fetch: &fetch,
        };
        let mut report = scan::scan_with_lookups(
            &repo,
            "main",
            false,
            ScanLookups {
                root: if adapter == Adapter::PnpmV9 {
                    lookup()
                } else {
                    Lookup::None
                },
                composer: composer::Lookup::None,
                nested: Lookup::None,
                yarn: if matches!(adapter, Adapter::YarnClassic | Adapter::YarnBerry) {
                    lookup()
                } else {
                    Lookup::None
                },
                bun: if adapter == Adapter::BunText {
                    lookup()
                } else {
                    Lookup::None
                },
                nuget: nuget::Lookup::None,
            },
        )
        .unwrap();
        report.project = Some(binding);
        let (scan_id, _) = approval::store_report(&store, report).unwrap();
        let (id, _) = intent::record_intent(
            &store,
            &scan_id,
            adapter,
            &[Selection {
                id: "dependencies:is-number".into(),
                target: Some("7.0.0".into()),
            }],
        )
        .unwrap();
        let identity = intent::runtime_preview(&store, "synthetic", &id).unwrap();
        let fingerprint = identity.fingerprint().unwrap();
        let receipt = intent::approve_prepare_with_runtime(
            &store,
            "synthetic",
            &id,
            &format!("PREPARE UPGRADES {}", &id[..12]),
            Some(&format!("RUN TRUSTED CHECKS {}", &id[..12])),
            &fingerprint,
            &format!("TRUST RUNTIME {}", &fingerprint[..12]),
        )
        .unwrap();
        let resolved = resolve_with(&store, &receipt, routing).unwrap();
        assert_eq!(
            resolved.status, "validated",
            "{manager}: {:?}",
            resolved.note
        );
        let original_commit = resolved.review.scope.commit.clone();
        let mut interrupted = open_prepared(&store, &resolved.id).unwrap();
        let validation = interrupted.validation_id.as_ref().unwrap();
        let recover_receipt = interrupted
            .approve_application(&store, &format!("APPROVE CANDIDATE {}", &validation[..12]))
            .unwrap();
        let q = interrupted
            .qualification
            .take()
            .unwrap()
            .interrupt_for_fixture();
        let err = super::super::transaction::apply_candidate(
            &store,
            &recover_receipt,
            &interrupted.candidate(),
            &q,
            &format!("APPLY CANDIDATE {}", &recover_receipt[..12]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Synthetic interruption"));
        assert_eq!(
            fs::read(repo.join("package.json")).unwrap(),
            interrupted.manifest
        );
        assert_eq!(fs::read(repo.join(lock_name)).unwrap(), l);
        assert!(
            crate::transaction::ensure_worktree_clear(&store, &resolved.review.scope.repo).is_err()
        );
        let check = super::super::transaction::portal_receipt_status(
            &store,
            "synthetic",
            "main",
            &interrupted.review_id,
            validation,
            &recover_receipt,
        )
        .unwrap();
        assert_eq!(check, "recovery_required");
        assert!(
            super::super::transaction::recover_for_project(
                &store,
                "synthetic",
                "wrong",
                &recover_receipt,
                &format!("RECOVER CANDIDATE {}", &recover_receipt[..12]),
            )
            .is_err()
        );
        super::super::transaction::recover_for_project(
            &store,
            "synthetic",
            "main",
            &recover_receipt,
            &format!("RECOVER CANDIDATE {}", &recover_receipt[..12]),
        )
        .unwrap();
        assert_eq!(
            super::super::transaction::portal_receipt_status(
                &store,
                "synthetic",
                "main",
                &interrupted.review_id,
                validation,
                &recover_receipt,
            )
            .unwrap(),
            "rolled_back"
        );
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), m);
        assert_eq!(fs::read(repo.join(lock_name)).unwrap(), l);
        assert!(!repository::scope(&repo, "main").unwrap().dirty);
        assert!(
            super::super::transaction::recover_bound_candidate(
                &store,
                &recover_receipt,
                &format!("RECOVER CANDIDATE {}", &recover_receipt[..12])
            )
            .is_err()
        );
        println!(
            "{manager}: actual signed runtime validation, interrupted apply and exact recovery PASS"
        );
        let reopened = open_prepared(&store, &resolved.id).unwrap();
        let validation_id = reopened.validation_id.as_ref().unwrap();
        let approval = reopened
            .approve_application(
                &store,
                &format!("APPROVE CANDIDATE {}", &validation_id[..12]),
            )
            .unwrap();
        reopened
            .apply_application(
                &store,
                &approval,
                &format!("APPLY CANDIDATE {}", &approval[..12]),
            )
            .unwrap();
        assert_eq!(
            fs::read(repo.join("package.json")).unwrap(),
            reopened.manifest
        );
        assert_eq!(fs::read(repo.join(lock_name)).unwrap(), reopened.lock);
        assert_eq!(
            repository::scope(&repo, "main").unwrap().commit,
            original_commit
        );
        assert!(
            reopened
                .apply_application(
                    &store,
                    &approval,
                    &format!("APPLY CANDIDATE {}", &approval[..12])
                )
                .is_err()
        );
        println!(
            "{manager}: real native signed intent + actual isolated resolver, frozen and trusted checks, persisted reopen and two-file apply PASS"
        );
    }
}
