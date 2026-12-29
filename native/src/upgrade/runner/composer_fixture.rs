//! Owner-approved exact PSR cloud fixture only. This entire module is cfg(test).
//! The actual runtime and source/archives are independently verified, not a production trust API.
use super::*;
use crate::archive_proof::{self, ArchiveManifest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::Write;

const FIXTURE_ROOT_ENV: &str = "BRANCHMINT_SYNTHETIC_COMPOSER_FIXTURE_ROOT";
const PHP_SHA: &str = "408b7c9a9d97e8c4cf18aa9e03e10f1e17e9bf3a1d3833c68b22731f9a5d5526";
const PHAR_SHA: &str = "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de";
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
const CASES: [(&str, &str, &str, &str, &str, &str); 3] = [
    (
        "log-300",
        "psr/log",
        "3.0.0",
        "fe5ea303b0887d5caefd3d431c3e61ad47037001",
        "bbc23516c85615f2f85b707bc10ba26e62033e2afd696e075575b68dc6e31928",
        "4109d4b3f74b78a13cb175029bcb2384f59f0a52",
    ),
    (
        "log-302",
        "psr/log",
        "3.0.2",
        "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3",
        "1e8dcf2df933fc3440b29146c5ca4e93ece51c5c7a9ac9653d926ec971c90892",
        "2961e31604f4f4de116b458f772c4aa21861c5b4",
    ),
    (
        "container-202",
        "psr/container",
        "2.0.2",
        "c71ecc56dfe541dbd90c5360474fbc405f8d5963",
        "3111f5b69d3a0f690f5f92d7aeacfb247f5ebd3c175088cce4b098e5d1b06ad7",
        "a0a43e15cb16e3ab95a991e1bffc813474b15cdf",
    ),
];
fn fixture_root() -> Option<PathBuf> {
    let path = PathBuf::from(env::var_os(FIXTURE_ROOT_ENV)?);
    if !path.is_absolute() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    (canonical.is_dir() && canonical == path).then_some(canonical)
}
fn root() -> PathBuf {
    fixture_root().expect("Explicit verified synthetic Composer fixture root required")
}
pub(super) fn provenance() -> PathBuf {
    root().join("fixture/public-archive-provenance")
}
fn extension_dir() -> PathBuf {
    root().join("root/usr/lib/php/20240924")
}
fn local_lib() -> PathBuf {
    root().join("root/usr/lib/x86_64-linux-gnu")
}
fn php() -> PathBuf {
    root().join("root/usr/bin/php8.4")
}
fn phar() -> PathBuf {
    root().join("downloads/composer-2.11.4.phar")
}
pub(crate) fn approved() -> bool {
    cfg!(target_os = "linux")
        && env::var("BRANCHMINT_APPROVED_SYNTHETIC_COMPOSER_TEST").as_deref() == Ok("1")
        && fixture_root().is_some()
}
pub(super) fn is_runtime(runtime: &Runtime) -> bool {
    approved()
        && runtime.adapter == Adapter::ComposerRoot
        && runtime.exe == php()
        && runtime.entry.as_ref() == Some(&phar())
}
pub(super) fn exact_scope(plan: &Intent) -> Result<()> {
    let actual: BTreeSet<_> = plan
        .public_versions
        .iter()
        .map(|v| (v.name.as_str(), v.version.as_str()))
        .collect();
    if !approved()
        || plan.target.adapter != Adapter::ComposerRoot
        || actual != CASES.into_iter().map(|(_, n, v, _, _, _)| (n, v)).collect()
        || plan.changes.len() != 1
        || plan.changes[0].name != "psr/log"
        || plan.changes[0].from != "3.0.0"
        || plan.changes[0].target != "3.0.2"
    {
        return Err("Exact approved PSR synthetic cloud fixture only".into());
    }
    Ok(())
}
pub(super) fn discover(plan: &Intent) -> Result<Runtime> {
    exact_scope(plan)?;
    if fingerprint_file(&php())? != PHP_SHA
        || fingerprint_file(&phar())? != PHAR_SHA
        || php().starts_with(&plan.scope.repo)
        || phar().starts_with(&plan.scope.repo)
    {
        return Err("Verified cloud PHP/Composer runtime bytes changed".into());
    }
    Ok(Runtime {
        exe: php(),
        entry: Some(phar()),
        adapter: Adapter::ComposerRoot,
        version: "2.11.4".into(),
    })
}
pub(super) fn bundle() -> Result<(Option<PathBuf>, Option<String>, usize)> {
    let mut files = BTreeMap::new();
    for ext in EXTENSIONS {
        let file = extension_dir().join(format!("{ext}.so"));
        files.insert(file.clone(), fingerprint_file(&file)?);
    }
    let argon = local_lib().join("libargon2.so.1");
    files.insert(argon.clone(), fingerprint_file(&argon)?);
    // Bind the exact explicit interpreter arguments and loader directory as well as local extension bytes.
    let digest = crate::scan::hash(&serde_json::to_vec(&(
        &files,
        EXTENSIONS,
        extension_dir(),
        local_lib(),
        "php -n; explicit extensions; offline; no scripts/plugins",
    ))?);
    Ok((Some(root()), Some(digest), files.len()))
}
pub(super) fn add_command(command: &mut Command) {
    command
        .arg("-n")
        .arg("-d")
        .arg(format!("extension_dir={}", extension_dir().display()));
    for ext in EXTENSIONS {
        command.arg("-d").arg(format!("extension={ext}"));
    }
}
pub(super) fn verify_php(
    runtime: &Runtime,
    cwd: &Path,
    env: &BTreeMap<OsString, OsString>,
) -> Result<()> {
    let output = Command::new(&runtime.exe)
        .args(["-n", "-r", "echo PHP_VERSION;"])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout != b"8.4.29" {
        return Err("Exact verified PHP 8.4.29 version required".into());
    }
    Ok(())
}
pub(super) fn add_env(e: &mut BTreeMap<OsString, OsString>) {
    for (k, v) in [
        ("COMPOSER_DISABLE_NETWORK", "1"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ASKPASS", "/bin/false"),
    ] {
        e.insert(k.into(), v.into());
    }
    e.insert("LD_LIBRARY_PATH".into(), local_lib().into_os_string());
}
pub(super) fn catalog(plan: &Intent, catalogue: &composer::FixtureCatalog) -> Result<OwnedProofs> {
    exact_scope(plan)?;
    if catalogue.len() != 2 {
        return Err("Unexpected public test catalogue".into());
    };
    for (_, name, version, _, _, _) in CASES {
        let metadata = catalogue
            .get(name)
            .ok_or("Missing fixture public release")?;
        composer::upgrade_public_release(name, version, metadata)
            .ok_or("Unverified public metadata")?;
    }
    Ok(OwnedProofs::Composer(catalogue.clone()))
}
pub(super) fn configure_home(
    job: &Path,
    catalogue: &composer::FixtureCatalog,
    resolving: bool,
) -> Result<()> {
    let home = job.join("home");
    let mut config = json!({"config":{"secure-http":true,"cache-read-only":true,"allow-plugins":false},"repositories":{"packagist.org":false}});
    if resolving {
        let packages = CASES
            .iter()
            .map(|(_, name, version, _, _, _)| {
                composer::upgrade_public_release(name, version, &catalogue[*name])
                    .cloned()
                    .ok_or("Missing exact release")
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        config["repositories"]["fixture-catalog"] = json!({"type":"package","package":packages});
    }
    fs::write(home.join("config.json"), serde_json::to_vec(&config)?)?;
    fs::write(home.join("composer.json"), b"{}")?;
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PackageEvidence {
    name: String,
    version: String,
    commit: String,
    tree: String,
    official_sha256: String,
    independent_sha256: String,
    manifest: ArchiveManifest,
    ignored: BTreeSet<String>,
}
fn git(repo: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    // Only the three previously fetched synthetic bare repos are read. Never a user repo or network call.
    if !repo.starts_with(provenance().join("repos"))
        || repo.join("objects/info/alternates").exists()
    {
        return Err("Unexpected fixture Git object store".into());
    }
    let mut cmd = Command::new("/usr/local/bin/git");
    cmd.env_clear()
        .env("HOME", provenance().join("home"))
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-C",
        ])
        .arg(repo)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(bytes) = input {
        child
            .stdin
            .take()
            .ok_or("Missing Git stdin")?
            .write_all(bytes)?;
    }
    let stdout = child.stdout.take().ok_or("Missing Git stdout")?;
    let stderr = child.stderr.take().ok_or("Missing Git stderr")?;
    let out = thread::spawn(move || repository::bounded(stdout, repository::LIMIT));
    let err = thread::spawn(move || repository::bounded(stderr, IO_LIMIT));
    let Some(status) = child.wait_timeout(Duration::from_secs(20))? else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Fixture Git timeout".into());
    };
    let bytes = out.join().map_err(|_| "Git output failed")??;
    err.join().map_err(|_| "Git diagnostic failed")??;
    if !status.success() {
        return Err("Fixture Git content proof failed".into());
    }
    Ok(bytes)
}
fn utf8(bytes: Vec<u8>) -> Result<String> {
    Ok(String::from_utf8(bytes)?.trim().into())
}
fn safe_name(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 500
        && p.split('/').all(|s| {
            !s.is_empty()
                && !matches!(s, "." | "..")
                && !s.eq_ignore_ascii_case(".git")
                && !s.ends_with(['.', ' '])
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
fn verified_archives(
    catalogue: &composer::FixtureCatalog,
    cache: &Path,
) -> Result<Vec<PackageEvidence>> {
    let mut result = vec![];
    for (id, name, version, commit, archive_pin, cache_key) in CASES {
        let exact = composer::upgrade_public_release(name, version, &catalogue[name])
            .ok_or("Missing authenticated fixture metadata")?;
        let repo_name = name
            .split('/')
            .next_back()
            .ok_or("Unexpected package name")?;
        let source = format!("https://github.com/php-fig/{repo_name}.git");
        let dist = format!("https://api.github.com/repos/php-fig/{repo_name}/zipball/{commit}");
        if exact["source"]["url"] != source
            || exact["source"]["reference"] != commit
            || exact["dist"]["url"] != dist
            || exact["dist"]["reference"] != commit
            || exact["dist"]["shasum"] != ""
        {
            return Err(
                "Exact fixture source/dist differs; empty shasum not an integrity proof".into(),
            );
        }
        let repo = provenance().join("repos").join(format!("{id}.git"));
        git(&repo, &["fsck", "--strict", "--no-dangling", commit], None)?;
        let raw = git(&repo, &["cat-file", "commit", commit], None)?;
        if utf8(git(
            &repo,
            &["hash-object", "-t", "commit", "--stdin"],
            Some(&raw),
        )?)? != commit
        {
            return Err("Source commit object hash mismatch".into());
        }
        let tree = utf8(git(
            &repo,
            &["rev-parse", &format!("{commit}^{{tree}}")],
            None,
        )?)?;
        if !raw.starts_with(format!("tree {tree}\n").as_bytes()) {
            return Err("Source tree identity mismatch".into());
        }
        let listing = git(&repo, &["ls-tree", "-r", "-z", commit], None)?;
        let mut files = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut ignored = BTreeSet::new();
        for row in listing.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            let text = std::str::from_utf8(row)?;
            let (prefix, path) = text.split_once('\t').ok_or("Malformed source Git tree")?;
            let parts = prefix.split(' ').collect::<Vec<_>>();
            if parts.len() != 3
                || parts[0] != "100644"
                || parts[1] != "blob"
                || !safe_name(path)
                || !seen.insert(path.to_ascii_lowercase())
                || parts[2].len() != 40
            {
                return Err("Unsupported source mode/path/type".into());
            }
            let blob = git(&repo, &["cat-file", "blob", parts[2]], None)?;
            if utf8(git(
                &repo,
                &["hash-object", "-t", "blob", "--stdin"],
                Some(&blob),
            )?)? != parts[2]
            {
                return Err("Source Git blob hash mismatch".into());
            }
            if path.ends_with(".gitattributes") {
                if path != ".gitattributes" {
                    return Err("Nested Git export attributes unsupported".into());
                }
                for rule in std::str::from_utf8(&blob)?.lines() {
                    let (name, attr) =
                        rule.split_once(' ').ok_or("Unsupported export attribute")?;
                    if attr != "export-ignore" || !matches!(name, ".gitattributes" | ".gitignore") {
                        return Err("Unsupported Git export attribute".into());
                    }
                    ignored.insert(name.to_owned());
                }
            }
            files.insert(
                path.to_owned(),
                archive_proof::FileProof {
                    sha256: crate::scan::hash(&blob),
                    bytes: blob.len(),
                    executable: false,
                },
            );
        }
        for name in &ignored {
            if files.remove(name).is_none() {
                return Err("Unverified Git export-ignore target".into());
            }
        }
        let independent = git(
            &repo,
            &[
                "archive",
                "--format=zip",
                "--prefix=independently-verified/",
                commit,
            ],
            None,
        )?;
        let official = regular_bytes(
            &provenance()
                .join("archives")
                .join(format!("{id}.official.zip")),
        )?;
        if crate::scan::hash(&official) != archive_pin {
            return Err("Official archive changed after verification".into());
        }
        let manifest = archive_proof::compare_composer_archives(
            commit,
            &format!("php-fig-{repo_name}-{}", &commit[..7]),
            &official,
            &independent,
        )?;
        if manifest.files != files {
            return Err("Archive files differ from individually verified Git blobs".into());
        }
        let path = cache
            .join("files")
            .join(name)
            .join(format!("{cache_key}.zip"));
        fs::create_dir_all(path.parent().ok_or("Cache parent missing")?)?;
        fs::write(&path, &official)?;
        let mut perm = fs::metadata(&path)?.permissions();
        perm.set_readonly(true);
        fs::set_permissions(&path, perm)?;
        result.push(PackageEvidence {
            name: name.into(),
            version: version.into(),
            commit: commit.into(),
            tree,
            official_sha256: archive_pin.into(),
            independent_sha256: crate::scan::hash(&independent),
            manifest,
            ignored,
        });
    }
    Ok(result)
}
pub(super) fn walk_files(root: &Path) -> Result<ArchiveManifest> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let mut result = ArchiveManifest::default();
    let mut todo = vec![root.to_owned()];
    let mut count = 0usize;
    let mut seen = BTreeSet::new();
    while let Some(dir) = todo.pop() {
        for e in fs::read_dir(dir)? {
            let path = e?.path();
            let m = fs::symlink_metadata(&path)?;
            count += 1;
            if count > 1000 || m.file_type().is_symlink() {
                return Err("Unsafe installed package path".into());
            }
            let rel = path
                .strip_prefix(root)?
                .to_str()
                .ok_or("Nonportable installed path")?;
            if !safe_name(rel) || !seen.insert(rel.to_ascii_lowercase()) {
                return Err("Unsafe or case-colliding installed path".into());
            }
            if m.is_dir() {
                #[cfg(unix)]
                if m.permissions().mode() & 0o7000 != 0 {
                    return Err("Unsupported installed directory mode".into());
                }
                result.directories.insert(rel.into());
                todo.push(path);
                continue;
            }
            if !m.is_file() {
                return Err("Unsupported installed file type".into());
            }
            #[cfg(unix)]
            if m.permissions().mode() & 0o7111 != 0 {
                return Err("Unsupported installed file mode".into());
            }
            let bytes = regular_bytes(&path)?;
            result.files.insert(
                rel.into(),
                archive_proof::FileProof {
                    sha256: crate::scan::hash(&bytes),
                    bytes: bytes.len(),
                    executable: false,
                },
            );
        }
    }
    Ok(result)
}
fn installed_evidence(
    cwd: &Path,
    lock: &[u8],
    evidence: &[PackageEvidence],
) -> Result<BTreeMap<String, PackageEvidence>> {
    let value = upgrade_pnpm::strict_json(lock)?;
    let rows = value["packages"]
        .as_array()
        .ok_or("Missing Composer locked packages")?;
    if rows.len() != 2
        || value["packages-dev"]
            .as_array()
            .is_none_or(|v| !v.is_empty())
    {
        return Err("Unexpected/direct-only Composer package graph".into());
    }
    let actual =
        upgrade_pnpm::strict_json(&regular_bytes(&cwd.join("vendor/composer/installed.json"))?)?;
    let actual = actual["packages"]
        .as_array()
        .ok_or("Missing Composer installed metadata")?;
    if actual.len() != 2 {
        return Err("Installed package count differs".into());
    }
    let mut result = BTreeMap::new();
    for row in rows {
        let name = row["name"].as_str().ok_or("Missing locked package name")?;
        let ver = row["version"].as_str().ok_or("Missing locked version")?;
        let p = evidence
            .iter()
            .find(|p| p.name == name && p.version == ver)
            .ok_or("Unproven installed release")?;
        let installed = actual
            .iter()
            .find(|p| p["name"] == name && p["version"] == ver)
            .ok_or("Wrong installed release")?;
        if installed["installation-source"] != "dist"
            || installed["source"] != row["source"]
            || installed["dist"] != row["dist"]
            || installed["autoload"] != row["autoload"]
            || walk_files(&cwd.join("vendor").join(name))? != p.manifest
        {
            return Err(
                "Installed package files or metadata differ from verified public archive".into(),
            );
        }
        result.insert(name.into(), p.clone());
    }
    Ok(result)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SuiteEvidence {
    pub(super) pair: crate::scan::Digests,
    pub(super) installed: BTreeMap<String, PackageEvidence>,
    pub(super) checks: Vec<String>,
}
fn run(
    runtime: &Runtime,
    cwd: &Path,
    env: &BTreeMap<OsString, OsString>,
    fingerprint: &str,
    args: &[&str],
) -> Result<Vec<u8>> {
    if runtime.fingerprint()? != fingerprint {
        return Err("Verified Composer runtime identity changed".into());
    }
    let (status, stdout) = runtime.command(
        cwd,
        &args.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
        env,
        Duration::from_secs(90),
    )?;
    if status != Some(0) || runtime.fingerprint()? != fingerprint {
        return Err(format!(
            "Composer fixture command {} failed or runtime changed",
            args[0]
        )
        .into());
    }
    Ok(stdout)
}
pub(super) fn validate(
    runtime: &Runtime,
    plan: &Intent,
    scope: &repository::Scope,
    job: &Path,
    pair_bytes: [&[u8]; 2],
    fingerprint: &str,
    catalogue: &composer::FixtureCatalog,
) -> Result<SuiteEvidence> {
    exact_scope(plan)?;
    let [manifest, lock] = pair_bytes;
    fs::create_dir(job)?;
    let env = runtime.env(job)?;
    configure_home(job, catalogue, false)?;
    let evidence = verified_archives(catalogue, &job.join("cache"))?;
    let cwd = job.join("snapshot");
    fs::create_dir(&cwd)?;
    crate::snapshot::copy(scope, &cwd)?;
    fs::write(cwd.join("composer.json"), manifest)?;
    fs::write(cwd.join("composer.lock"), lock)?;
    let expected = inventory(scope, &cwd)?;
    run(
        runtime,
        &cwd,
        &env,
        fingerprint,
        &[
            "validate",
            "--strict",
            "--check-lock",
            "--no-check-all",
            "--no-check-publish",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ],
    )?;
    run(
        runtime,
        &cwd,
        &env,
        fingerprint,
        &[
            "install",
            "--prefer-dist",
            "--no-progress",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ],
    )?;
    if inventory(scope, &cwd)? != expected {
        return Err("Frozen Composer install changed tracked files".into());
    }
    let installed = installed_evidence(&cwd, lock, &evidence)?;
    run(
        runtime,
        &cwd,
        &env,
        fingerprint,
        &[
            "check-platform-reqs",
            "--lock",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ],
    )?;
    // Execute only the separately approved, checksum-pinned synthetic script after verifying every installed file.
    let script = provenance().join("synthetic-check.php");
    if fingerprint_file(&script)?
        != "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
    {
        return Err("Trusted synthetic check changed".into());
    }
    let version = &installed["psr/log"].version;
    let output = Command::new(&runtime.exe)
        .arg("-n")
        .arg(&script)
        .arg(&cwd)
        .arg(version)
        .current_dir(&cwd)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success()
        || !String::from_utf8(output.stdout)?.starts_with("PASS PHP 8.4.29 psr/log ")
        || inventory(scope, &cwd)? != expected
        || installed_evidence(&cwd, lock, &evidence)? != installed
        || runtime.fingerprint()? != fingerprint
    {
        return Err(
            "Trusted synthetic Composer baseline/candidate check failed or changed bytes".into(),
        );
    }
    for (_, name, _, _, pin, key) in CASES {
        if crate::scan::hash(&regular_bytes(
            &job.join("cache/files")
                .join(name)
                .join(format!("{key}.zip")),
        )?) != pin
        {
            return Err("Verified cache changed during installation".into());
        }
    }
    Ok(SuiteEvidence {
        pair: pair(manifest, lock),
        installed,
        checks: vec!["frozen_install".into(), "test".into()],
    })
}

#[test]
#[ignore = "owner-approved exact PSR cloud fixture: actual signed PHP/Composer resolver and archive-bound frozen runtime checks"]
fn live_cloud_composer_archive_bound_signed_runner_recovery() {
    use crate::{
        approval::{self, Selection},
        nuget, project,
        scan::{self, Lookup, ScanLookups},
    };
    assert!(approved());
    let fixture = root().join("fixture/public-packagist-psr");
    let mut catalog = composer::FixtureCatalog::new();
    for name in ["log", "container"] {
        catalog.insert(
            format!("psr/{name}"),
            serde_json::from_slice(
                &fs::read(
                    fixture
                        .join("metadata")
                        .join(format!("psr-{name}.full.json")),
                )
                .unwrap(),
            )
            .unwrap(),
        );
    }
    let routing = ResolveRouting::SyntheticComposer {
        catalog: catalog.clone(),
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
    let m = fs::read(fixture.join("baseline-composer.json")).unwrap();
    let l = fs::read(fixture.join("baseline-composer.lock")).unwrap();
    assert_eq!(
        scan::hash(&m),
        "8674fa1d95fcdfafcd16d55cf0292a44327f922fd60fd80e223ddc6033df84d5"
    );
    assert_eq!(
        scan::hash(&l),
        "7c59b7566031a9fd680806f2475b7205130b156d2886b69b874ecf1eb8726341"
    );
    fs::write(repo.join("composer.json"), &m).unwrap();
    fs::write(repo.join("composer.lock"), &l).unwrap();
    repository::git(&repo, &["add", "composer.json", "composer.lock"]).unwrap();
    repository::git(
        &repo,
        &["commit", "-m", "approved PSR synthetic public fixture"],
    )
    .unwrap();
    let store = Store::new(&t.path().join("state")).unwrap();
    let names = vec!["psr/log".into(), "psr/container".into()];
    let input = project::Input {
        id: "psrfixture".into(),
        name: "PSR synthetic".into(),
        repo: repo.clone(),
        default_branch: "main".into(),
        branches: vec!["main".into()],
        public_npm: false,
        allowed_scopes: vec![],
        public_composer_packages: names,
        public_yarn_packages: vec![],
        public_bun_packages: vec![],
        public_nuget_packages: vec![],
        public_nested_npm: false,
        notifications: None,
    };
    let (binding, _) = project::save(&store, input, false, "REGISTER PROJECT psrfixture").unwrap();
    let mut report = scan::scan_with_lookups(
        &repo,
        "main",
        false,
        ScanLookups {
            root: Lookup::None,
            composer: composer::Lookup::Fixture(&catalog),
            nested: Lookup::None,
            yarn: Lookup::None,
            bun: Lookup::None,
            nuget: nuget::Lookup::None,
        },
    )
    .unwrap();
    report.project = Some(binding);
    let (scan_id, _) = approval::store_report(&store, report).unwrap();
    let (intent_id, _) = intent::record_intent(
        &store,
        &scan_id,
        Adapter::ComposerRoot,
        &[Selection {
            id: "composer:.:require:psr/log".into(),
            target: Some("3.0.2".into()),
        }],
    )
    .unwrap();
    let identity = intent::runtime_preview(&store, "psrfixture", &intent_id).unwrap();
    let fingerprint = identity.fingerprint().unwrap();
    assert_eq!(identity.executable_sha256, PHP_SHA);
    assert_eq!(identity.entry_sha256.as_deref(), Some(PHAR_SHA));
    assert_eq!(identity.bundle_files, 14);
    let receipt = intent::approve_prepare_with_runtime(
        &store,
        "psrfixture",
        &intent_id,
        &format!("PREPARE UPGRADES {}", &intent_id[..12]),
        Some(&format!("RUN TRUSTED CHECKS {}", &intent_id[..12])),
        &fingerprint,
        &format!("TRUST RUNTIME {}", &fingerprint[..12]),
    )
    .unwrap();
    let resolved = resolve_with(&store, &receipt, &routing).unwrap();
    assert_eq!(resolved.status, "validated", "{:?}", resolved.note);
    assert_eq!(fs::read(repo.join("composer.json")).unwrap(), m);
    assert_eq!(fs::read(repo.join("composer.lock")).unwrap(), l);
    assert!(!repo.join("vendor").exists());
    assert!(!super::super::adapter_enabled(Adapter::ComposerRoot));
    let proof = resolved
        .composer_archive_proof
        .as_ref()
        .expect("signed archive proof");
    let baseline: SuiteEvidence = serde_json::from_value(proof["baseline"].clone()).unwrap();
    let updated: SuiteEvidence = serde_json::from_value(proof["updated"].clone()).unwrap();
    assert_eq!(
        baseline.installed["psr/container"],
        updated.installed["psr/container"]
    );
    assert_eq!(baseline.installed["psr/log"].version, "3.0.0");
    assert_eq!(updated.installed["psr/log"].version, "3.0.2");
    let proof_digest = scan::hash(&serde_json::to_vec(proof).unwrap());
    assert_eq!(
        resolved
            .qualification
            .as_ref()
            .unwrap()
            .archive_proof_digest(),
        Some(proof_digest.as_str())
    );
    // Even an internally signed prepared record with altered archive proof cannot reopen against original validation.
    let mut altered: StoredPrepared = store
        .get(crate::state::UPGRADE_PREPARED, &resolved.id)
        .unwrap();
    altered.composer_archive_proof.as_mut().unwrap()["baseline"]["installed"]["psr/log"]["commit"] =
        json!("0".repeat(40));
    let bad_id = store.put(crate::state::UPGRADE_PREPARED, &altered).unwrap();
    assert!(open_prepared(&store, &bad_id).is_err());
    let mut reopened = open_prepared(&store, &resolved.id).unwrap();
    assert_eq!(
        reopened
            .qualification
            .as_ref()
            .unwrap()
            .archive_proof_digest(),
        Some(proof_digest.as_str())
    );
    let validation_id = reopened.validation_id.clone().unwrap();
    let approval = reopened
        .approve_application(
            &store,
            &format!("APPROVE CANDIDATE {}", &validation_id[..12]),
        )
        .unwrap();
    reopened.qualification = Some(
        reopened
            .qualification
            .take()
            .unwrap()
            .interrupt_for_fixture(),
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
    assert_eq!(
        fs::read(repo.join("composer.json")).unwrap(),
        reopened.manifest
    );
    assert_eq!(fs::read(repo.join("composer.lock")).unwrap(), l);
    super::super::transaction::recover_bound_candidate(
        &store,
        &approval,
        &format!("RECOVER CANDIDATE {}", &approval[..12]),
    )
    .unwrap();
    assert_eq!(fs::read(repo.join("composer.json")).unwrap(), m);
    assert_eq!(fs::read(repo.join("composer.lock")).unwrap(), l);
    let reopened = open_prepared(&store, &resolved.id).unwrap();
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
        fs::read(repo.join("composer.json")).unwrap(),
        reopened.manifest
    );
    assert_eq!(fs::read(repo.join("composer.lock")).unwrap(), reopened.lock);
    assert!(!repo.join("vendor").exists());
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
        "Composer real native signed intent, PHP/PHAR+module runtime identity {}, actual offline resolver, Git/archive-bound frozen baseline+candidate, trusted tests, proof digest {}, signed reopen/tamper rejection/two-file partial recovery/apply/replay refusal PASS",
        fingerprint, proof_digest
    );
}

pub(crate) mod local_native;
