//! Native isolated npm preparation and validation. No customer checkout mutation.
use crate::{
    Result,
    approval::{self, Plan},
    repository::{self, LIMIT},
    scan::{self, Digests},
    snapshot,
    state::{PLANS, RUNS, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;

const PUBLIC_NPM: &str = "https://registry.npmjs.org/";
const SAFE_NPM: &[&str] = &[
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--strict-ssl=true",
    "--allow-git=none",
    "--allow-remote=none",
    "--allow-file=none",
    "--allow-directory=none",
    "--registry=https://registry.npmjs.org/",
];
const IO_LIMIT: usize = 2 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockDelta {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub metadata_changed: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub exit_code: Option<i32>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Suite {
    pub state: String,
    pub checks: Vec<Check>,
}
impl Suite {
    fn not_run() -> Self {
        Self {
            state: "not_run".into(),
            checks: vec![],
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Validation {
    pub state: String,
    pub baseline: Suite,
    pub updated: Suite,
}
impl Validation {
    fn not_run() -> Self {
        Self {
            state: "not_run".into(),
            baseline: Suite::not_run(),
            updated: Suite::not_run(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedRun {
    pub plan_id: String,
    pub receipt_id: String,
    pub started_at_ms: u64,
    pub artifact_token: String,
    pub status: String,
    pub validation: Validation,
    pub artifacts: Option<Digests>,
    pub lock_delta: Vec<LockDelta>,
    pub note: Option<String>,
    pub source_edits: usize,
    pub impact: Vec<crate::impact::Impact>,
}
struct Npm {
    node: PathBuf,
    cli: PathBuf,
}
fn is_regular(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file())
}
impl Npm {
    fn discover() -> Result<Self> {
        let path = env::var_os("PATH").ok_or("Node.js/npm not found on PATH")?;
        let dirs: Vec<_> = env::split_paths(&path)
            .filter(|p| p.is_absolute())
            .collect();
        let node_name = if cfg!(windows) { "node.exe" } else { "node" };
        let node = dirs
            .iter()
            .map(|d| d.join(node_name))
            .find(|p| is_regular(p))
            .ok_or("Install supported Node.js with npm and retry")?;
        let node = dunce::canonicalize(node)?;
        let parent = node.parent().ok_or("Invalid Node executable path")?;
        let mut candidates = vec![
            parent.join("node_modules/npm/bin/npm-cli.js"),
            parent.join("../lib/node_modules/npm/bin/npm-cli.js"),
            parent.join("../share/nodejs/npm/bin/npm-cli.js"),
        ];
        for dir in dirs {
            if !cfg!(windows)
                && let Ok(p) = dunce::canonicalize(dir.join("npm"))
                && p.file_name().is_some_and(|n| n == "npm-cli.js")
            {
                candidates.push(p);
            }
            candidates.push(dir.join("node_modules/npm/bin/npm-cli.js"));
        }
        let cli = candidates
            .into_iter()
            .find(|p| is_regular(p) && p.file_name().is_some_and(|p| p == "npm-cli.js"))
            .ok_or("npm CLI could not be resolved")?;
        Ok(Self {
            node,
            cli: dunce::canonicalize(cli)?,
        })
    }
    fn local_identity(&self) -> Result<(String, String, String)> {
        use sha2::{Digest, Sha256};
        let mut identity = Vec::new();
        for p in [&self.node, &self.cli] {
            let name = p.to_str().ok_or("Unsupported npm runtime path")?;
            #[cfg(windows)]
            if !matches!(p.components().next(),Some(std::path::Component::Prefix(pref)) if matches!(pref.kind(),std::path::Prefix::Disk(_)|std::path::Prefix::VerbatimDisk(_)))
            {
                return Err("Local npm runtime must use a local drive path".into());
            }
            if dunce::canonicalize(p)? != *p || !fs::metadata(p)?.is_file() {
                return Err("Local npm runtime identity changed".into());
            }
            let mut file = fs::File::open(p)?;
            let mut hash = Sha256::new();
            let mut buf = [0u8; 65536];
            let mut total = 0usize;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.checked_add(n).ok_or("Runtime size overflow")?;
                if total > 512 * 1024 * 1024 {
                    return Err("Local npm runtime file exceeds review limit".into());
                }
                hash.update(&buf[..n]);
            }
            identity.extend_from_slice(&(name.len() as u64).to_le_bytes());
            identity.extend_from_slice(name.as_bytes());
            identity.extend_from_slice(&hash.finalize());
        }
        Ok((
            self.node.to_string_lossy().into_owned(),
            self.cli.to_string_lossy().into_owned(),
            scan::hash(&identity),
        ))
    }
    fn command(
        &self,
        cwd: &Path,
        args: &[&str],
        environment: &BTreeMap<OsString, OsString>,
        limit: Duration,
    ) -> Result<(Option<i32>, Vec<u8>)> {
        let mut cmd = Command::new(&self.node);
        cmd.arg(&self.cli)
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let stdout = child.stdout.take().ok_or("Missing npm stdout")?;
        let stderr = child.stderr.take().ok_or("Missing npm stderr")?;
        let out = thread::spawn(move || repository::bounded(stdout, IO_LIMIT));
        let err = thread::spawn(move || repository::bounded(stderr, IO_LIMIT));
        let status = match child.wait_timeout(limit)? {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("npm command exceeded time limit".into());
            }
        };
        let stdout = out.join().map_err(|_| "Failed reading npm output")??;
        let _stderr = err.join().map_err(|_| "Failed reading npm diagnostics")??;
        Ok((status.code(), stdout))
    }
    fn check(
        &self,
        cwd: &Path,
        args: &[&str],
        environment: &BTreeMap<OsString, OsString>,
        name: &str,
        timeout: u64,
    ) -> Check {
        let result = self.command(cwd, args, environment, Duration::from_secs(timeout));
        let code = result.ok().and_then(|(code, _)| code);
        Check {
            name: name.into(),
            status: if code == Some(0) { "passed" } else { "failed" }.into(),
            exit_code: code,
        }
    }
    fn require_controls(
        &self,
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        let (code, out) = self.command(
            cwd,
            &["config", "ls", "-l"],
            environment,
            Duration::from_secs(15),
        )?;
        if code != Some(0) {
            return Err("npm configuration check failed".into());
        }
        let text = String::from_utf8(out)?;
        if !["allow-git", "allow-remote", "allow-file", "allow-directory"]
            .iter()
            .all(|key| {
                text.lines()
                    .any(|l| l.split_once('=').is_some_and(|(k, _)| k.trim() == *key))
            })
        {
            return Err("npm lacks required supply-chain controls; use a supported recent npm 11 release or newer".into());
        }
        Ok(())
    }
}
pub(crate) fn local_npm_runtime_identity() -> Result<(String, String, String)> {
    Npm::discover()?.local_identity()
}
fn job_environment(job: &Path) -> Result<BTreeMap<OsString, OsString>> {
    let mut result = BTreeMap::new();
    for key in [
        "PATH",
        "Path",
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "LANG",
        "LC_ALL",
        "TZ",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "NODE_USE_ENV_PROXY",
    ] {
        if let Some(v) = env::var_os(key) {
            result.insert(key.into(), v);
        }
    }
    let home = job.join("home");
    let tmp = job.join("tmp");
    let cache = job.join("npm-cache");
    for d in [&home, &tmp, &cache] {
        fs::create_dir(d)?;
    }
    let conf = home.join(".npmrc");
    let global = home.join("global-npmrc");
    fs::write(&conf, b"")?;
    fs::write(&global, b"")?;
    for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        result.insert(key.into(), home.as_os_str().to_owned());
    }
    for key in ["TEMP", "TMP", "TMPDIR"] {
        result.insert(key.into(), tmp.as_os_str().to_owned());
    }
    for (k, v) in [
        ("npm_config_cache", &cache),
        ("npm_config_userconfig", &conf),
        ("npm_config_globalconfig", &global),
    ] {
        result.insert(k.into(), v.as_os_str().to_owned());
    }
    for (k, v) in [
        ("CI", "true"),
        ("npm_config_registry", PUBLIC_NPM),
        ("npm_config_ignore_scripts", "true"),
        ("npm_config_audit", "false"),
        ("npm_config_fund", "false"),
        ("npm_config_update_notifier", "false"),
        ("npm_config_fetch_retries", "1"),
    ] {
        result.insert(k.into(), v.into());
    }
    Ok(result)
}
fn file_bytes(path: &Path) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.len() > LIMIT as u64
        || dunce::canonicalize(path)? != path
    {
        return Err("Unsafe prepared file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err("Prepared file exceeds safety limit".into());
    }
    Ok(bytes)
}
fn exact_manifest(plan: &Plan, input: &scan::PreparationInput) -> Result<Value> {
    let mut m = input.manifest.clone();
    for c in &plan.changes {
        let v = m
            .get_mut(&c.category)
            .and_then(|v| v.get_mut(&c.name))
            .ok_or("Approved package declaration disappeared")?;
        if v.as_str() != Some(c.declared.as_str()) {
            return Err("Approved declaration changed".into());
        }
        *v = Value::String(c.target.clone());
    }
    Ok(m)
}
fn run_checks(
    npm: &Npm,
    dest: &Path,
    manifest: &Value,
    environment: &BTreeMap<OsString, OsString>,
) -> Suite {
    let checks = ["test", "typecheck", "lint", "build"]
        .into_iter()
        .filter(|n| {
            manifest
                .get("scripts")
                .and_then(|v| v.get(n))
                .and_then(Value::as_str)
                .is_some()
        })
        .collect::<Vec<_>>();
    if checks.is_empty() {
        return Suite::not_run();
    }
    let mut args = vec!["ci"];
    args.extend_from_slice(SAFE_NPM);
    let install = npm.check(dest, &args, environment, "npm ci (scripts disabled)", 180);
    if install.status != "passed" {
        return Suite {
            state: "failed".into(),
            checks: vec![install],
        };
    }
    let mut results = vec![install];
    for check in checks {
        results.push(npm.check(
            dest,
            &["run", check, "--ignore-scripts"],
            environment,
            check,
            120,
        ));
    }
    Suite {
        state: if results.iter().all(|c| c.status == "passed") {
            "passed"
        } else {
            "failed"
        }
        .into(),
        checks: results,
    }
}
fn run_inner(
    store: &Store,
    plan: &Plan,
    input: &scan::PreparationInput,
    run: &mut PreparedRun,
    validate: bool,
) -> Result<()> {
    let npm = Npm::discover()?;
    let job = tempfile::Builder::new()
        .prefix("branchmint-native-")
        .tempdir()?;
    let job_path = dunce::canonicalize(job.path())?;
    if job_path.starts_with(&plan.scope.repo) {
        return Err("Unsafe validation location".into());
    }
    let env = job_environment(&job_path)?;
    let prepared = job_path.join("prepared");
    fs::create_dir(&prepared)?;
    npm.require_controls(&prepared, &env)?;
    let expected = exact_manifest(plan, input)?;
    fs::write(
        prepared.join("package.json"),
        serde_json::to_vec_pretty(&expected)?,
    )?;
    fs::write(prepared.join("package-lock.json"), &input.lock_bytes)?;
    let mut args = vec!["install", "--package-lock-only"];
    args.extend_from_slice(SAFE_NPM);
    let lock_resolution = npm.check(&prepared, &args, &env, "npm package-lock-only", 180);
    if lock_resolution.status != "passed" {
        return Err("npm lock resolution failed".into());
    }
    let m = file_bytes(&prepared.join("package.json"))?;
    let l = file_bytes(&prepared.join("package-lock.json"))?;
    let manifest: Value = serde_json::from_slice(&m)?;
    let lock: Value = serde_json::from_slice(&l)?;
    let delta = scan::verify_resolved_lock(input, &expected, &manifest, &lock, &plan.changes)?;
    store.write_run_artifact(&run.artifact_token, "package.json", &m)?;
    store.write_run_artifact(&run.artifact_token, "package-lock.json", &l)?;
    run.artifacts = Some(Digests {
        manifest: scan::hash(&m),
        lock: Some(scan::hash(&l)),
    });
    run.lock_delta = delta;
    run.status = "prepared".into();
    if validate {
        let base = job_path.join("base-check");
        let updated = job_path.join("updated-check");
        fs::create_dir(&base)?;
        fs::create_dir(&updated)?;
        snapshot::copy(&plan.scope, &base)?;
        snapshot::copy(&plan.scope, &updated)?;
        fs::write(updated.join("package.json"), &m)?;
        fs::write(updated.join("package-lock.json"), &l)?;
        let baseline = run_checks(&npm, &base, &input.manifest, &env);
        let after = if baseline.state == "passed" {
            run_checks(&npm, &updated, &manifest, &env)
        } else {
            Suite::not_run()
        };
        let state = if baseline.state == "passed" && after.state == "passed" {
            "passed"
        } else if baseline.state == "not_run" {
            "not_run"
        } else {
            "failed"
        };
        if state == "failed" {
            run.status = if baseline.state == "passed" {
                "compatibility_review_required"
            } else {
                "baseline_failed"
            }
            .into();
        }
        run.validation = Validation {
            state: state.into(),
            baseline,
            updated: after,
        };
    }
    approval::check_fresh(store, plan)?;
    Ok(())
}
const LOCAL_NPM: &[&str] = &[
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--strict-ssl=true",
    "--allow-git=none",
    "--allow-remote=none",
    "--allow-file=none",
    "--allow-directory=none",
    "--logs-max=0",
    "--loglevel=silent",
];

/// Explicit one-time local npm metadata check. The real package manager is
/// authoritative; only a bounded stable-version list leaves the child process.
pub(crate) fn local_npm_versions(
    config: &crate::local_npm_config::Config,
    manifest: &[u8],
    rows: &[crate::local_npm_lookup::LookupRow],
) -> Result<Vec<crate::local_npm_lookup::LookupResultRow>> {
    use crate::local_npm_lookup::{LookupResultRow, parse_versions};
    if rows.is_empty() || rows.len() > 20 {
        return Err("Select 1-20 exact npm packages".into());
    }
    let npm = Npm::discover()?;
    if npm.local_identity()?.2 != config.profile.runtime_fingerprint {
        return Err("Local npm runtime changed; review a fresh plan".into());
    }
    let job = tempfile::Builder::new()
        .prefix("branchmint-local-version-")
        .tempdir()?;
    let job_path = dunce::canonicalize(job.path())?;
    let mut env = job_environment(&job_path)?;
    crate::local_npm_config::clear_ambient_routing(&mut env);
    env.insert("npm_config_fetch_retries".into(), "0".into());
    let cwd = job_path.join("metadata");
    fs::create_dir(&cwd)?;
    fs::write(cwd.join("package.json"), manifest)?;
    npm.require_controls(&cwd, &env)?;
    config.stage(&job_path, &[&cwd], &mut env)?;
    let result = (|| -> Result<Vec<LookupResultRow>> {
        let mut result = Vec::new();
        for row in rows {
            // User selected exact stable package identity, never an npm option,
            // alias, URL or shell argument. npm owns configured registry lookup.
            if !crate::npm::package_name(&row.name) {
                return Err("Invalid local package identity".into());
            }
            let mut args = vec!["view", row.name.as_str(), "versions", "--json"];
            args.extend_from_slice(LOCAL_NPM);
            let observed = npm
                .command(&cwd, &args, &env, Duration::from_secs(30))
                .ok()
                .and_then(|(code, stdout)| {
                    if code == Some(0) {
                        parse_versions(&stdout, &row.locked, &row.declared).ok()
                    } else {
                        None
                    }
                });
            let (versions, recommended, status) = if let Some((v, r)) = observed {
                (v, r, "checked")
            } else {
                (vec![], None, "unavailable")
            };
            result.push(LookupResultRow {
                id: row.id.clone(),
                locked: row.locked.clone(),
                versions,
                recommended,
                status: status.into(),
            });
        }
        Ok(result)
    })();
    config.clear(&job_path, &[&cwd], &mut env)?;
    result
}
fn verify_local_pair(
    plan: &Plan,
    before_m: &[u8],
    before_l: &[u8],
    after_m: &[u8],
    after_l: &[u8],
) -> Result<Vec<LockDelta>> {
    let profile = plan.local_npm.as_ref().ok_or("Local npm profile missing")?;
    let delta = crate::local_npm_verify::verify_pair(
        before_m,
        before_l,
        after_m,
        after_l,
        &plan.changes,
        &profile.origins()?,
    )?;
    crate::local_npm_verify::verify_origin_mapping(
        after_l,
        &profile.default_registry,
        &profile.scoped_registries,
    )?;
    Ok(delta)
}
fn local_install(
    npm: &Npm,
    dir: &Path,
    env: &BTreeMap<OsString, OsString>,
    m: &[u8],
    l: &[u8],
) -> Suite {
    let mut args = vec!["ci"];
    args.extend_from_slice(LOCAL_NPM);
    let mut checks = vec![npm.check(
        dir,
        &args,
        env,
        "npm ci (local registry, scripts disabled)",
        180,
    )];
    if checks[0].status != "passed" {
        return Suite {
            state: "failed".into(),
            checks,
        };
    }
    let unchanged = file_bytes(&dir.join("package.json")).is_ok_and(|x| x == m)
        && file_bytes(&dir.join("package-lock.json")).is_ok_and(|x| x == l);
    checks.push(Check {
        name: "npm ci preserves exact manifest and lock".into(),
        status: if unchanged { "passed" } else { "failed" }.into(),
        exit_code: Some(if unchanged { 0 } else { 1 }),
    });
    Suite {
        state: if unchanged { "passed" } else { "failed" }.into(),
        checks,
    }
}
fn local_trusted_checks(
    npm: &Npm,
    dir: &Path,
    manifest: &Value,
    env: &BTreeMap<OsString, OsString>,
    suite: &mut Suite,
    m: &[u8],
    l: &[u8],
) {
    if suite.state != "passed" {
        return;
    }
    for check in ["test", "typecheck", "lint", "build"] {
        if manifest
            .get("scripts")
            .and_then(|s| s.get(check))
            .and_then(Value::as_str)
            .is_some()
        {
            suite
                .checks
                .push(npm.check(dir, &["run", check, "--ignore-scripts"], env, check, 120));
        }
    }
    let unchanged = file_bytes(&dir.join("package.json")).is_ok_and(|x| x == m)
        && file_bytes(&dir.join("package-lock.json")).is_ok_and(|x| x == l);
    suite.checks.push(Check {
        name: "exact candidate after trusted checks".into(),
        status: if unchanged { "passed" } else { "failed" }.into(),
        exit_code: Some(if unchanged { 0 } else { 1 }),
    });
    suite.state = if suite.checks.iter().all(|c| c.status == "passed") {
        "passed"
    } else {
        "failed"
    }
    .into();
}
/// Separate user-authorized npm process: registry credentials are staged only
/// in private temporary configuration and removed before any project scripts.
type LocalResolved = (Vec<u8>, Vec<u8>, Vec<LockDelta>, Suite, Suite);
fn run_local_npm(store: &Store, plan: &Plan, run: &mut PreparedRun) -> Result<()> {
    let profile = plan
        .local_npm
        .as_ref()
        .ok_or("Local registry plan required")?;
    let current = repository::scope(&plan.scope.repo, &plan.scope.branch)?;
    if (!(plan.local_npm_preview_only || plan.local_npm_allow_unrelated_dirty) && current.dirty)
        || current.checked_out.as_deref() != Some(plan.scope.branch.as_str())
        || current.commit != plan.scope.commit
    {
        return Err("Clean exact selected worktree required".into());
    }
    approval::check_local_before_prepare(plan)?;
    let config = crate::local_npm_config::Config::discover(&plan.scope.repo)?;
    if config.profile != *profile {
        return Err("Local npm config or credential source changed; review a fresh plan".into());
    }
    let (before_m, before_l) = approval::local_source(plan)?;
    let expected = crate::local_npm_verify::validate_input(
        &before_m,
        &before_l,
        &plan.changes,
        &profile.origins()?,
    )?;
    let npm = Npm::discover()?;
    if npm.local_identity()?.2 != profile.runtime_fingerprint {
        return Err("Local npm runtime changed; review a fresh plan".into());
    }
    let job = tempfile::Builder::new()
        .prefix("branchmint-local-npm-")
        .tempdir()?;
    let job_path = dunce::canonicalize(job.path())?;
    if job_path.starts_with(&plan.scope.repo) {
        return Err("Unsafe isolated npm location".into());
    }
    let mut env = job_environment(&job_path)?;
    crate::local_npm_config::clear_ambient_routing(&mut env);
    let prep = job_path.join("prepared");
    let base = job_path.join("baseline");
    let updated = job_path.join("updated");
    for d in [&prep, &base, &updated] {
        fs::create_dir(d)?;
    }
    // Test required npm controls before exposing credentials.
    npm.require_controls(&prep, &env)?;
    snapshot::copy_for_local_npm(&plan.scope, &base)?;
    snapshot::copy_for_local_npm(&plan.scope, &updated)?;
    fs::write(prep.join("package.json"), &expected)?;
    fs::write(prep.join("package-lock.json"), &before_l)?;
    config.stage(&job_path, &[&prep, &base, &updated], &mut env)?;
    let attempt = (|| -> Result<LocalResolved> {
        let mut args = vec!["install", "--package-lock-only"];
        args.extend_from_slice(LOCAL_NPM);
        let check = npm.check(
            &prep,
            &args,
            &env,
            "npm package-lock-only (reviewed local npm)",
            180,
        );
        if check.status != "passed" {
            return Err("Local npm resolution failed".into());
        }
        let m = file_bytes(&prep.join("package.json"))?;
        let l = file_bytes(&prep.join("package-lock.json"))?;
        let delta = verify_local_pair(plan, &before_m, &before_l, &m, &l)?;
        fs::write(updated.join("package.json"), &m)?;
        fs::write(updated.join("package-lock.json"), &l)?;
        let baseline = local_install(&npm, &base, &env, &before_m, &before_l);
        let after = if baseline.state == "passed" {
            local_install(&npm, &updated, &env, &m, &l)
        } else {
            Suite::not_run()
        };
        Ok((m, l, delta, baseline, after))
    })();
    // Clear temporary credential files and explicit env even after failure.
    config.clear(&job_path, &[&prep, &base, &updated], &mut env)?;
    let (m, l, delta, mut baseline, mut after) = attempt?;
    // Project code runs only after credential configuration has been removed.
    // As with the existing public validator, a snapshot is not an OS sandbox.
    local_trusted_checks(
        &npm,
        &base,
        &serde_json::from_slice(&before_m)?,
        &env,
        &mut baseline,
        &before_m,
        &before_l,
    );
    if baseline.state == "passed" {
        local_trusted_checks(
            &npm,
            &updated,
            &serde_json::from_slice(&m)?,
            &env,
            &mut after,
            &m,
            &l,
        );
    }
    let passed = baseline.state == "passed" && after.state == "passed";
    run.validation = Validation {
        state: if passed { "passed" } else { "failed" }.into(),
        baseline,
        updated: after,
    };
    if !passed {
        run.status = "blocked".into();
        run.note = Some("Isolated local npm validation failed; repository unchanged".into());
        return Ok(());
    }
    approval::check_fresh(store, plan)?;
    if plan.local_npm_allow_unrelated_dirty {
        approval::check_local_before_prepare(plan)?;
    }
    store.write_run_artifact(&run.artifact_token, "package.json", &m)?;
    store.write_run_artifact(&run.artifact_token, "package-lock.json", &l)?;
    run.artifacts = Some(Digests {
        manifest: scan::hash(&m),
        lock: Some(scan::hash(&l)),
    });
    run.lock_delta = delta;
    run.status = if plan.local_npm_preview_only {
        "preview_prepared"
    } else {
        "prepared"
    }
    .into();
    Ok(())
}
pub fn prepare(
    store: &Store,
    plan_id: &str,
    receipt_id: &str,
    validate: bool,
    checks_confirmation: Option<&str>,
) -> Result<(String, PreparedRun)> {
    let plan = approval::verify(store, plan_id, receipt_id)?;
    let _project = plan
        .project
        .as_ref()
        .map(|p| store.operation_lease("projects", &p.id))
        .transpose()?;
    approval::verify(store, plan_id, receipt_id)?;
    let local = plan.local_npm.is_some();
    let check_prefix = if plan.local_npm_allow_unrelated_dirty {
        "RUN LOCAL NPM DIRTY APPLY AND TRUSTED CHECKS "
    } else if plan.local_npm_preview_only {
        "RUN LOCAL NPM PREVIEW AND TRUSTED CHECKS "
    } else if local {
        "RUN LOCAL NPM AND TRUSTED CHECKS "
    } else {
        "RUN TRUSTED CHECKS "
    };
    if (local && !validate)
        || (validate
            && checks_confirmation != Some(format!("{check_prefix}{}", &plan_id[..12]).as_str()))
    {
        return Err("Running project scripts requires separate explicit consent; snapshot is not a security sandbox".into());
    }
    let input = if local {
        approval::local_source(&plan)?;
        None
    } else {
        Some(scan::preparation_input(&plan)?)
    };
    approval::verify(store, plan_id, receipt_id)?;
    let started_at_ms = approval::now_ms()?;
    store.consume_receipt(receipt_id)?;
    let (token, _dir) = store.create_run_directory()?;
    let mut run = PreparedRun {
        plan_id: plan_id.into(),
        receipt_id: receipt_id.into(),
        started_at_ms,
        artifact_token: token,
        status: "blocked".into(),
        validation: Validation::not_run(),
        artifacts: None,
        lock_delta: vec![],
        note: None,
        source_edits: 0,
        impact: if local {
            vec![]
        } else {
            crate::impact::inspect(&plan)?
        },
    };
    let result = if let Some(input) = input {
        run_inner(store, &plan, &input, &mut run, validate)
    } else {
        run_local_npm(store, &plan, &mut run)
    };
    if let Err(error) = result {
        run.status = "blocked".into();
        run.note = Some(if local {
            "Local npm preparation blocked. Review supported registry configuration, selected exact versions and isolated validation; no repository files changed.".into()
        } else {
            error.to_string().chars().take(400).collect()
        });
    }
    let id = store.put(RUNS, &run)?;
    Ok((id, run))
}
/// Read and verify a prepared artifact without changing the customer repository.
pub fn verified_prepared_files(
    store: &Store,
    plan_id: &str,
    run_id: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (p, run) = verified_run(store, plan_id, run_id)?;
    verified_artifact_bytes(store, &p, &run)
}
fn verified_artifact_bytes(
    store: &Store,
    p: &Plan,
    run: &PreparedRun,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let digest = run
        .artifacts
        .as_ref()
        .ok_or("Missing prepared artifact digests")?;
    let m = store.read_run_artifact(&run.artifact_token, "package.json")?;
    let l = store.read_run_artifact(&run.artifact_token, "package-lock.json")?;
    if scan::hash(&m) != digest.manifest || digest.lock.as_deref() != Some(scan::hash(&l).as_str())
    {
        return Err("Prepared artifacts modified".into());
    }
    if p.local_npm.is_some() {
        let (before_m, before_l) = approval::local_source(p)?;
        if verify_local_pair(p, &before_m, &before_l, &m, &l)? != run.lock_delta {
            return Err("Prepared local lock delta changed".into());
        }
        return Ok((m, l));
    }
    let input = scan::preparation_input(p)?;
    let expected = exact_manifest(p, &input)?;
    let manifest: Value = serde_json::from_slice(&m)?;
    let lock: Value = serde_json::from_slice(&l)?;
    if scan::verify_resolved_lock(&input, &expected, &manifest, &lock, &p.changes)?
        != run.lock_delta
    {
        return Err("Prepared lock delta changed".into());
    }
    Ok((m, l))
}

pub(crate) fn verified_run(
    store: &Store,
    plan_id: &str,
    run_id: &str,
) -> Result<(Plan, PreparedRun)> {
    verified_run_mode(store, plan_id, run_id, false)
}
fn verified_run_mode(
    store: &Store,
    plan_id: &str,
    run_id: &str,
    repair: bool,
) -> Result<(Plan, PreparedRun)> {
    let p: Plan = store.get(PLANS, plan_id)?;
    let run: PreparedRun = store.get(RUNS, run_id)?;
    if run.plan_id != plan_id
        || (p.local_npm.is_none() && p.registry != "public-npm")
        || (p.local_npm.is_some() && (repair || run.validation.state != "passed"))
        || run.status
            != if repair {
                "compatibility_review_required"
            } else if p.local_npm_preview_only {
                "preview_prepared"
            } else {
                "prepared"
            }
        || run.source_edits != 0
        || run.artifacts.as_ref().is_none_or(|a| a.lock.is_none())
        || run.lock_delta.is_empty()
        || if p.local_npm.is_some() {
            !run.impact.is_empty()
        } else {
            !crate::impact::matches_plan(&run.impact, &p)
        }
    {
        return Err("Run not eligible for application or recovery".into());
    }
    let receipt: approval::Receipt = store.get(crate::state::RECEIPTS, &run.receipt_id)?;
    if receipt.plan_id != plan_id
        || receipt.branch != p.scope.branch
        || receipt.commit != p.scope.commit
        || run.started_at_ms < receipt.issued_at_ms
        || run.started_at_ms >= receipt.expires_at_ms
    {
        return Err("Prepared run does not match its approval receipt".into());
    }
    store.verify_consumed(&run.receipt_id)?;
    let passed = |s: &Suite| {
        s.state == "passed"
            && s.checks.len() >= 2
            && s.checks
                .iter()
                .all(|c| c.status == "passed" && c.exit_code == Some(0))
    };
    let not_run = |s: &Suite| s.state == "not_run" && s.checks.is_empty();
    match run.validation.state.as_str() {
        "passed"
            if !repair && passed(&run.validation.baseline) && passed(&run.validation.updated) => {}
        "not_run"
            if !repair && not_run(&run.validation.baseline) && not_run(&run.validation.updated) => {
        }
        "failed"
            if repair
                && passed(&run.validation.baseline)
                && run.validation.updated.state == "failed"
                && run.validation.updated.checks.first().is_some_and(|c| {
                    c.name == "npm ci (scripts disabled)"
                        && c.status == "passed"
                        && c.exit_code == Some(0)
                })
                && run
                    .validation
                    .updated
                    .checks
                    .iter()
                    .skip(1)
                    .any(|c| c.status == "failed") => {}
        _ => return Err("Run does not have valid validation evidence".into()),
    }
    approval::check_fresh(store, &p)?;
    Ok((p, run))
}

pub(crate) fn verified_repair_run(
    store: &Store,
    run_id: &str,
) -> Result<(Plan, PreparedRun, Vec<u8>, Vec<u8>)> {
    let r: PreparedRun = store.get(RUNS, run_id)?;
    let (p, r) = verified_run_mode(store, &r.plan_id, run_id, true)?;
    let (m, l) = verified_artifact_bytes(store, &p, &r)?;
    Ok((p, r, m, l))
}
pub(crate) fn validate_repair_snapshot(
    plan: &Plan,
    manifest: &[u8],
    lock: &[u8],
    edits: &[(String, String, String)],
) -> Result<Suite> {
    let npm = Npm::discover()?;
    let job = tempfile::Builder::new()
        .prefix("branchmint-repair-")
        .tempdir()?;
    let job_path = dunce::canonicalize(job.path())?;
    if job_path.starts_with(&plan.scope.repo) {
        return Err("Unsafe repair validation location".into());
    }
    let dest = job_path.join("updated");
    fs::create_dir(&dest)?;
    snapshot::copy(&plan.scope, &dest)?;
    fs::write(dest.join("package.json"), manifest)?;
    fs::write(dest.join("package-lock.json"), lock)?;
    for (path, before, replacement) in edits {
        if !crate::impact::source_path(path) {
            return Err("Invalid candidate source path".into());
        }
        let f = dest.join(path);
        if scan::hash(&file_bytes(&f)?) != *before {
            return Err("Snapshot source digest differs".into());
        }
        fs::write(&f, replacement)?;
    }
    let expected = snapshot::tracked_paths(&plan.scope)?
        .into_iter()
        .map(|p| {
            let digest = scan::hash(&file_bytes(&dest.join(&p))?);
            Ok((p, digest))
        })
        .collect::<Result<Vec<_>>>()?;
    let environment = job_environment(&job_path)?;
    npm.require_controls(&dest, &environment)?;
    let manifest: Value = serde_json::from_slice(manifest)?;
    let updated = run_checks(&npm, &dest, &manifest, &environment);
    for (path, digest) in expected {
        if scan::hash(&file_bytes(&dest.join(&path))?) != digest {
            return Err("Repair validation changed a tracked file".into());
        }
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{approval::Selection, registry::PublicRegistry, scan::Lookup};
    use serde_json::json;
    fn git(repo: &Path, args: &[&str]) -> String {
        String::from_utf8(repository::git(repo, args).unwrap())
            .unwrap()
            .trim()
            .into()
    }
    #[test]
    #[ignore = "live disposable public npm fixture; explicitly opt in"]
    fn live_native_preparation() {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        git(&repo, &["config", "core.autocrlf", "true"]);
        let m = json!({"name":"branchmint-native-fixture","version":"1.0.0","private":true,"dependencies":{"is-number":"6.0.0"},"devDependencies":{"is-buffer":"2.0.5"},"scripts":{"test":"node test.cjs"}});
        fs::write(
            repo.join("package.json"),
            serde_json::to_vec_pretty(&m).unwrap(),
        )
        .unwrap();
        fs::write(repo.join("test.cjs"),b"const assert=require('node:assert/strict');assert.equal(require('is-number')(5),true);assert.equal(require('is-buffer')(Buffer.from('ok')),true);\n").unwrap();
        let init = root.join("init");
        fs::create_dir(&init).unwrap();
        let env = job_environment(&init).unwrap();
        let npm = Npm::discover().unwrap();
        npm.require_controls(&repo, &env).unwrap();
        let mut args = vec!["install", "--package-lock-only"];
        args.extend_from_slice(SAFE_NPM);
        assert_eq!(
            npm.check(&repo, &args, &env, "fixture setup", 180).status,
            "passed"
        );
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        git(&repo, &["switch", "-c", "feature"]);
        git(&repo, &["switch", "main"]);
        fs::write(repo.join("test.cjs"), b"// dirty main must survive\n").unwrap();
        let before = git(&repo, &["status", "--porcelain"]);
        let state = Store::new(&root.join("state")).unwrap();
        let registry = PublicRegistry::default();
        let lookup = |name: &str| registry.fetch(name);
        let (scan_id, _) = approval::scan_and_store(
            &state,
            &repo,
            "feature",
            false,
            Lookup::Public {
                allowed_scopes: &[],
                fetch: &lookup,
            },
        )
        .unwrap();
        let (plan_id, _) = approval::create_plan(
            &state,
            &scan_id,
            &[Selection {
                id: "dependencies:is-number".into(),
                target: Some("7.0.0".into()),
            }],
        )
        .unwrap();
        let (receipt_id, _) =
            approval::approve(&state, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
        assert!(prepare(&state, &plan_id, &receipt_id, true, None).is_err());
        let (run_id, run) = prepare(
            &state,
            &plan_id,
            &receipt_id,
            true,
            Some(&format!("RUN TRUSTED CHECKS {}", &plan_id[..12])),
        )
        .unwrap();
        assert_eq!(run.status, "prepared", "{run:?}");
        assert!(
            crate::transaction::apply(
                &state,
                &plan_id,
                &run_id,
                &repo,
                &format!("APPLY {}", &run_id[..12])
            )
            .is_err()
        );
        let worktree = root.join("feature-worktree");
        git(
            &repo,
            &["worktree", "add", worktree.to_str().unwrap(), "feature"],
        );
        let applied = crate::transaction::apply(
            &state,
            &plan_id,
            &run_id,
            &worktree,
            &format!("APPLY {}", &run_id[..12]),
        )
        .unwrap();
        assert_eq!(applied.status, "applied_local");
        assert_eq!(
            git(&worktree, &["diff", "--name-only"]),
            "package-lock.json\npackage.json"
        );
        assert!(!applied.committed && !applied.pushed);
        let applied_lock: Value =
            serde_json::from_slice(&fs::read(worktree.join("package-lock.json")).unwrap()).unwrap();
        assert_eq!(
            applied_lock["packages"]["node_modules/is-number"]["version"],
            "7.0.0"
        );
        assert_eq!(
            applied_lock["packages"]["node_modules/is-buffer"]["version"],
            "2.0.5"
        );
        assert_eq!(run.validation.state, "passed");
        let (mb, lb) = verified_prepared_files(&state, &plan_id, &run_id).unwrap();
        let m: Value = serde_json::from_slice(&mb).unwrap();
        let l: Value = serde_json::from_slice(&lb).unwrap();
        assert_eq!(m["dependencies"]["is-number"], "7.0.0");
        assert_eq!(l["packages"]["node_modules/is-number"]["version"], "7.0.0");
        assert_eq!(l["packages"]["node_modules/is-buffer"]["version"], "2.0.5");
        assert_eq!(git(&repo, &["branch", "--show-current"]), "main");
        assert_eq!(git(&repo, &["status", "--porcelain"]), before);
        assert_eq!(
            fs::read(repo.join("test.cjs")).unwrap(),
            b"// dirty main must survive\n"
        );
        assert!(
            prepare(&state, &plan_id, &receipt_id, false, None)
                .unwrap_err()
                .to_string()
                .contains("already used")
        );
    }

    #[test]
    #[ignore = "live disposable public npm compatibility repair; explicitly opt in"]
    fn live_native_compatibility_repair() {
        use crate::compatibility::{self, EditRequest};
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let repo = root.join("repair-fixture");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(repo.join("src")).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        git(&repo, &["config", "core.autocrlf", "true"]);
        let m = json!({"name":"branchmint-native-repair-fixture","version":"1.0.0","private":true,"dependencies":{"is-number":"6.0.0"},"devDependencies":{"is-buffer":"2.0.5"},"scripts":{"test":"node test.cjs"}});
        fs::write(
            repo.join("package.json"),
            serde_json::to_vec_pretty(&m).unwrap(),
        )
        .unwrap();
        let source = "const isNumber=require('is-number');\nmodule.exports=value=>require('is-number/package.json').version.startsWith('6.')&&isNumber(value);\n";
        let replacement =
            "const isNumber=require('is-number');\nmodule.exports=value=>isNumber(value);\n";
        let tests=b"const assert=require('node:assert/strict');const check=require('./src/adapter.cjs');assert.equal(check(5),true);assert.equal(check('bad'),false);\n";
        fs::write(repo.join("src/adapter.cjs"), source).unwrap();
        fs::write(repo.join("test.cjs"), tests).unwrap();
        let init = root.join("init");
        fs::create_dir(&init).unwrap();
        let env = job_environment(&init).unwrap();
        let npm = Npm::discover().unwrap();
        npm.require_controls(&repo, &env).unwrap();
        let mut args = vec!["install", "--package-lock-only"];
        args.extend_from_slice(SAFE_NPM);
        assert_eq!(
            npm.check(&repo, &args, &env, "fixture setup", 180).status,
            "passed"
        );
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "repairable fixture"]);
        let state = Store::new(&root.join("state")).unwrap();
        let registry = PublicRegistry::default();
        let lookup = |name: &str| registry.fetch(name);
        let (scan_id, _) = approval::scan_and_store(
            &state,
            &repo,
            "main",
            false,
            Lookup::Public {
                allowed_scopes: &[],
                fetch: &lookup,
            },
        )
        .unwrap();
        let (plan_id, _) = approval::create_plan(
            &state,
            &scan_id,
            &[Selection {
                id: "dependencies:is-number".into(),
                target: Some("7.0.0".into()),
            }],
        )
        .unwrap();
        let (receipt_id, _) =
            approval::approve(&state, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
        let (run_id, run) = prepare(
            &state,
            &plan_id,
            &receipt_id,
            true,
            Some(&format!("RUN TRUSTED CHECKS {}", &plan_id[..12])),
        )
        .unwrap();
        assert_eq!(run.status, "compatibility_review_required", "{run:?}");
        assert_eq!(run.validation.baseline.state, "passed");
        assert_eq!(run.validation.updated.state, "failed");
        let context = compatibility::context(&state, &run_id).unwrap();
        assert!(context.repair_eligible);
        assert_eq!(context.source_candidates.len(), 1);
        assert_eq!(context.source_candidates[0].path, "src/adapter.cjs");
        let edit = EditRequest {
            path: "src/adapter.cjs".into(),
            package: "is-number".into(),
            before_hash: context.source_candidates[0].before_hash.clone(),
            replacement: replacement.into(),
            reason: "Remove obsolete synthetic version gate while retaining the same isNumber call"
                .into(),
        };
        let mut bad = edit.clone();
        bad.path = "test.cjs".into();
        assert!(compatibility::create_candidate(&state, &run_id, &[bad]).is_err());
        let mut bad = edit.clone();
        bad.replacement = format!("{replacement}\nfetch('https://example.invalid')");
        assert!(compatibility::create_candidate(&state, &run_id, &[bad]).is_err());
        let (id, _) = compatibility::create_candidate(&state, &run_id, &[edit]).unwrap();
        let diff = compatibility::diff(&state, &id).unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].diff.changed_lines, 2);
        assert!(compatibility::validate(&state, &id, "wrong").is_err());
        let (repair_id, repair) =
            compatibility::validate(&state, &id, &format!("VALIDATE REPAIR {}", &id[..12]))
                .unwrap();
        assert_eq!(repair.status, "validated", "{repair:?}");
        assert_eq!(repair.validation.state, "passed");
        assert!(git(&repo, &["status", "--porcelain"]).is_empty());
        assert!(crate::transaction::apply_repair(&state, &repair_id, &repo, "wrong").is_err());
        let old_test = fs::read(repo.join("test.cjs")).unwrap();
        let applied = crate::transaction::apply_repair(
            &state,
            &repair_id,
            &repo,
            &format!("APPLY REPAIR {}", &repair_id[..12]),
        )
        .unwrap();
        assert_eq!(applied.source_edits, 1);
        assert!(!applied.committed && !applied.pushed);
        assert_eq!(
            git(&repo, &["diff", "--name-only"]),
            "package-lock.json\npackage.json\nsrc/adapter.cjs"
        );
        assert_eq!(fs::read(repo.join("test.cjs")).unwrap(), old_test);
        let after_lock: Value =
            serde_json::from_slice(&fs::read(repo.join("package-lock.json")).unwrap()).unwrap();
        assert_eq!(
            after_lock["packages"]["node_modules/is-buffer"]["version"],
            "2.0.5"
        );
        assert_eq!(
            fs::read_to_string(repo.join("src/adapter.cjs"))
                .unwrap()
                .replace("\r\n", "\n"),
            replacement
        );
        assert!(
            crate::transaction::recover_repair(
                &state,
                &repair_id,
                &repo,
                &format!("RECOVER REPAIR {}", &repair_id[..12])
            )
            .is_err()
        );
    }
}
