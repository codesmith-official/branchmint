//! Exact opt-in synthetic offline Cargo fixture. No production gate/authority.
use super::*;
use crate::{
    repository, scan,
    state::{CARGO_LOCAL_FIXTURE, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;

const MODE: &str = "cargo-local-fixture-v1";
const CARGO_SHA: &str = "f5feea24962b670205ff7e8d9d465e4a2444f8e5b741beb063d3060d09c40f7f";
const RUSTC_SHA: &str = "4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df";
const M_SHA: &str = "914b2083b7061def5d8154d65e009929af125dc2f5b51bf395da2d9bbe1a6441";
const L_SHA: &str = "4ab15ea7c6a907bd03db51a70dba4f246fc8ae0e663979008a7b1de7649d9bce";
const LIB_SHA: &str = "933b97aa775aabd099df1962fcb3f7495a1cefc87c7f3da78f1e51c4dbfacc62";
const ARCHIVES: [(&str, &str, &str); 3] = [
    (
        "base64",
        "0.22.1",
        "72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6",
    ),
    (
        "base64",
        "0.23.1",
        "ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5",
    ),
    (
        "itoa",
        "1.0.19",
        "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4",
    ),
];
const INDEX: [(&str, &str); 3] = [
    (
        "config.json",
        "5b943a2c6f7eb743f7308aba07bdbb47d9ae44aafecd832d7f15df186afbafb3",
    ),
    (
        ".cache/ba/se/base64",
        "a0da95f758f60dc199fe3e918cdcb4bb32480b03e01a15d2588f9d22016c68cb",
    ),
    (
        ".cache/it/oa/itoa",
        "a7842d9e799f4b366b95cf03f5ab1dc4b86a607970e1594d0b42f4883110e95a",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    mode: String,
    source: repository::Scope,
    source_digests: scan::Digests,
    source_lib_sha256: String,
    cargo: PathBuf,
    cargo_sha256: String,
    rustc: PathBuf,
    rustc_sha256: String,
    registry: String,
    selected: String,
    from: String,
    target: String,
    /// Stable list, not a JSON map keyed by a tuple.
    approved: Vec<(String, String, String)>,
    index_pins: Vec<(String, String)>,
    review_phrase: String,
}
impl Binding {
    fn sign(mut self, phrase: &str) -> Result<Self> {
        self.review_phrase.clear();
        let id = scan::hash(&serde_json::to_vec(&self)?);
        if phrase != format!("TRUST LOCAL CARGO {}", &id[..12]) {
            return Err("Exact local Cargo review phrase required".into());
        }
        self.review_phrase = phrase.into();
        Ok(self)
    }
    fn verify(&self, scope: &repository::Scope, m: &[u8], l: &[u8], lib: &[u8]) -> Result<()> {
        if *self != self.clone().sign(&self.review_phrase)?
            || self.mode != MODE
            || self.source != *scope
            || self.source_digests != digest(m, l)
            || self.source_lib_sha256 != LIB_SHA
            || scan::hash(lib) != LIB_SHA
            || self.cargo_sha256 != CARGO_SHA
            || self.rustc_sha256 != RUSTC_SHA
            || scan::hash(&pinned_bytes(&self.cargo, CARGO_SHA, 64 * 1024 * 1024)?) != CARGO_SHA
            || scan::hash(&pinned_bytes(&self.rustc, RUSTC_SHA, 64 * 1024 * 1024)?) != RUSTC_SHA
            || self.registry != SOURCE
            || self.selected != "base64"
            || self.from != "0.22.1"
            || self.target != "0.23.1"
            || self.approved != ARCHIVES.map(|(n, v, c)| (n.into(), v.into(), c.into()))
            || self.index_pins != INDEX.map(|(n, c)| (n.into(), c.into()))
        {
            return Err("Local Cargo fixture review binding differs".into());
        }
        let old = manifest(m)?;
        if old.direct.get(&self.selected) != Some(&self.from) {
            return Err("Selected Cargo source disagrees".into());
        }
        lock(l, &old, &catalog())?;
        Ok(())
    }
}
fn digest(m: &[u8], l: &[u8]) -> scan::Digests {
    scan::Digests {
        manifest: scan::hash(m),
        lock: Some(scan::hash(l)),
    }
}
fn catalog() -> Catalog {
    ARCHIVES
        .into_iter()
        .map(|(n, v, c)| ((n.into(), v.into()), c.into()))
        .collect()
}
fn pinned_bytes(path: &Path, pin: &str, cap: usize) -> Result<Vec<u8>> {
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !path.is_file()
        || path.metadata()?.len() > cap as u64
    {
        return Err("Unsafe fixture asset".into());
    }
    let mut data = Vec::new();
    fs::File::open(path)?
        .take((cap + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > cap || scan::hash(&data) != pin {
        return Err("Fixture asset digest differs".into());
    }
    Ok(data)
}
fn copy_cache(
    binding: &Binding,
    fixture: &Path,
    home: &Path,
    source_manifest: &[u8],
) -> Result<()> {
    use crate::cargo_local_source::{self, ArchivePin, IndexPin, Profile};
    let archives = binding
        .approved
        .iter()
        .map(|(n, v, h)| ArchivePin {
            name: n.clone(),
            version: v.clone(),
            sha256: h.clone(),
        })
        .collect::<Vec<_>>();
    let declared = manifest(source_manifest)?;
    if declared.direct.get(&binding.selected) != Some(&binding.from) {
        return Err("Selected Cargo signed baseline drift".into());
    }
    let mut scope = declared.direct.into_iter().collect::<BTreeSet<_>>();
    scope.insert((binding.selected.clone(), binding.target.clone()));
    let index_pins = binding
        .index_pins
        .iter()
        .cloned()
        .collect::<BTreeMap<_, _>>();
    let config_sha256 = index_pins
        .get("config.json")
        .ok_or("Missing signed registry config")?
        .clone();
    let indexes = binding
        .approved
        .iter()
        .map(|(n, _, _)| n.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            let relative = match name.len() {
                1 => format!(".cache/1/{name}"),
                2 => format!(".cache/2/{name}"),
                3 => format!(".cache/3/{}/{name}", &name[..1]),
                _ => format!(".cache/{}/{}/{name}", &name[..2], &name[2..4]),
            };
            Ok(IndexPin {
                sha256: index_pins
                    .get(&relative)
                    .ok_or("Missing signed sparse index pin")?
                    .clone(),
                name,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if indexes.len() + 1 != index_pins.len() {
        return Err("Unexpected signed index pin".into());
    }
    let profile = Profile {
        registry: binding.registry.clone(),
        config_sha256,
        archives,
        indexes,
    };
    let id = profile.fingerprint(&scope)?;
    let got = cargo_local_source::acquire(&profile, &scope, &fixture.join("cargo-home"), home)?;
    assert_eq!(got, id);
    println!("PASS generic signed Cargo exact local sparse index/archive acquisition");
    Ok(())
}
fn command(binding: &Binding, cwd: &Path, job: &Path, args: &[&str]) -> Result<Vec<u8>> {
    pinned_bytes(&binding.cargo, CARGO_SHA, 64 * 1024 * 1024)?;
    pinned_bytes(&binding.rustc, RUSTC_SHA, 64 * 1024 * 1024)?;
    let home = job.join("home");
    let cache = job.join("cargo-home");
    let target = job.join("target");
    fs::create_dir_all(&home)?;
    let path = std::env::join_paths([
        binding.cargo.parent().ok_or("Toolchain bin unavailable")?,
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])?;
    let mut child = Command::new(&binding.cargo)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("HOME", &home)
        .env("CARGO_HOME", &cache)
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC", &binding.rustc)
        .env("CARGO_TARGET_DIR", &target)
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("Fixture stdout unavailable")?;
    let stderr = child.stderr.take().ok_or("Fixture stderr unavailable")?;
    let out = thread::spawn(move || repository::bounded(stdout, LIMIT));
    let err = thread::spawn(move || repository::bounded(stderr, LIMIT));
    let status = match child.wait_timeout(Duration::from_secs(90))? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Cargo fixture timeout".into());
        }
    };
    let bytes = out.join().map_err(|_| "Fixture output reader failed")??;
    let errors = err
        .join()
        .map_err(|_| "Fixture diagnostic reader failed")??;
    if !status.success() {
        eprintln!("{}", String::from_utf8_lossy(&errors));
        return Err("Offline native Cargo fixture failed".into());
    }
    pinned_bytes(&binding.cargo, CARGO_SHA, 64 * 1024 * 1024)?;
    pinned_bytes(&binding.rustc, RUSTC_SHA, 64 * 1024 * 1024)?;
    Ok(bytes)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    mode: String,
    binding: String,
    before: scan::Digests,
    after: scan::Digests,
    checks: Vec<String>,
}

#[test]
#[ignore = "exact previously reviewed offline Cargo fixture; no production gate"]
fn signed_native_cargo_selected_frozen_and_durable_recovery() {
    assert_eq!(
        std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CARGO_TEST").as_deref(),
        Ok("1")
    );
    assert!(cfg!(all(target_os = "linux", target_arch = "x86_64")));
    let fixture = PathBuf::from(std::env::var_os("BRANCHMINT_CARGO_FIXTURE_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    let bin = PathBuf::from(std::env::var_os("BRANCHMINT_CARGO_FIXTURE_TOOLCHAIN").unwrap())
        .canonicalize()
        .unwrap();
    let m = pinned_bytes(&fixture.join("before-Cargo.toml"), M_SHA, LIMIT).unwrap();
    let l = pinned_bytes(&fixture.join("before-Cargo.lock"), L_SHA, LIMIT).unwrap();
    let lib = pinned_bytes(&fixture.join("project/src/lib.rs"), LIB_SHA, LIMIT).unwrap();
    let t = tempfile::tempdir().unwrap();
    let repo = t.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    for (path, data) in [("Cargo.toml", &m), ("Cargo.lock", &l), ("src/lib.rs", &lib)] {
        fs::write(repo.join(path), data).unwrap();
    }
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Synthetic"],
        vec!["config", "user.email", "fixture@example.invalid"],
        vec!["config", "core.autocrlf", "false"],
        vec!["add", "Cargo.toml", "Cargo.lock", "src/lib.rs"],
        vec!["commit", "-m", "exact Cargo fixture"],
    ] {
        repository::git(&repo, &args).unwrap();
    }
    let scope = repository::scope(&repo, "main").unwrap();
    let profile = Binding {
        mode: MODE.into(),
        source: scope.clone(),
        source_digests: digest(&m, &l),
        source_lib_sha256: LIB_SHA.into(),
        cargo: bin.join("cargo"),
        cargo_sha256: CARGO_SHA.into(),
        rustc: bin.join("rustc"),
        rustc_sha256: RUSTC_SHA.into(),
        registry: SOURCE.into(),
        selected: "base64".into(),
        from: "0.22.1".into(),
        target: "0.23.1".into(),
        approved: ARCHIVES
            .map(|(n, v, c)| (n.into(), v.into(), c.into()))
            .to_vec(),
        index_pins: INDEX.map(|(n, c)| (n.into(), c.into())).to_vec(),
        review_phrase: String::new(),
    };
    let token = scan::hash(&serde_json::to_vec(&profile).unwrap());
    assert!(profile.clone().sign("YES").is_err());
    let binding = profile
        .sign(&format!("TRUST LOCAL CARGO {}", &token[..12]))
        .unwrap();
    let store = Store::new(&t.path().join("state")).unwrap();
    let bid = store.put(CARGO_LOCAL_FIXTURE, &binding).unwrap();
    let reopened: Binding = store.get(CARGO_LOCAL_FIXTURE, &bid).unwrap();
    reopened.verify(&scope, &m, &l, &lib).unwrap();
    let mut edited = reopened.clone();
    edited.target = "0.23.2".into();
    assert!(edited.verify(&scope, &m, &l, &lib).is_err());
    // Native resolver runs only in fresh disposable copy with pinned exact
    // archives/index; no pre-extracted cache, config, auth or user credentials.
    let job = t.path().join("job");
    let cwd = job.join("snapshot");
    fs::create_dir_all(cwd.join("src")).unwrap();
    for (path, data) in [("Cargo.toml", &m), ("Cargo.lock", &l), ("src/lib.rs", &lib)] {
        fs::write(cwd.join(path), data).unwrap();
    }
    copy_cache(&reopened, &fixture, &job.join("cargo-home"), &m).unwrap();
    let g = command(
        &reopened,
        &cwd,
        &job,
        &["metadata", "--locked", "--offline", "--format-version=1"],
    )
    .unwrap();
    let Detection::Root(source) = inspect_committed(&scope).unwrap() else {
        panic!("Missing Cargo report root")
    };
    let evidence = Evidence {
        manifest: &m,
        lock: &l,
        metadata: &g,
        snapshot: &cwd,
        cache: &job.join("cargo-home"),
        target: &job.join("target"),
        runtime_sha256: &reopened.cargo_sha256,
    };
    let report = verify_native_report(&source, &evidence, &catalog()).unwrap();
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.rows[0].locked, "0.22.1");
    assert!(!report.update_lookup_performed && !report.upgrade_eligible);
    let mut tamper: Value = serde_json::from_slice(&g).unwrap();
    tamper["workspace_root"] = json!("/unexpected-root");
    let bad = serde_json::to_vec(&tamper).unwrap();
    let wrong = Evidence {
        metadata: &bad,
        ..evidence
    };
    assert!(verify_native_report(&source, &wrong, &catalog()).is_err());
    println!(
        "PASS actual native read-only Cargo metadata, strict root paths/identity, no lookup or upgrade eligibility"
    );
    let mm = manifest(&m).unwrap();
    graph(&g, &mm, &lock(&l, &mm, &catalog()).unwrap()).unwrap();
    let output = command(&reopened, &cwd, &job, &["test", "--locked", "--offline"]).unwrap();
    assert!(String::from_utf8_lossy(&output).contains("1 passed"));
    assert_eq!(fs::read(cwd.join("Cargo.toml")).unwrap(), m);
    assert_eq!(fs::read(cwd.join("Cargo.lock")).unwrap(), l);
    command(
        &reopened,
        &cwd,
        &job,
        &["add", "base64@=0.23.1", "--offline"],
    )
    .unwrap();
    let nm = fs::read(cwd.join("Cargo.toml")).unwrap();
    let nl = fs::read(cwd.join("Cargo.lock")).unwrap();
    let ng = command(
        &reopened,
        &cwd,
        &job,
        &["metadata", "--locked", "--offline", "--format-version=1"],
    )
    .unwrap();
    assert_eq!(
        selected_pair(
            (&m, &l, &g),
            (&nm, &nl, &ng),
            "base64",
            "0.23.1",
            &catalog()
        )
        .unwrap(),
        vec!["add", "base64@=0.23.1", "--offline"]
    );
    let output = command(&reopened, &cwd, &job, &["test", "--locked", "--offline"]).unwrap();
    assert!(String::from_utf8_lossy(&output).contains("1 passed"));
    assert_eq!(fs::read(cwd.join("Cargo.toml")).unwrap(), nm);
    assert_eq!(fs::read(cwd.join("Cargo.lock")).unwrap(), nl);
    assert_eq!(fs::read(cwd.join("src/lib.rs")).unwrap(), lib);
    assert_eq!(fs::read(repo.join("Cargo.toml")).unwrap(), m);
    assert_eq!(fs::read(repo.join("Cargo.lock")).unwrap(), l);
    let candidate = Candidate {
        mode: MODE.into(),
        binding: bid,
        before: digest(&m, &l),
        after: digest(&nm, &nl),
        checks: vec!["metadata_locked".into(), "cargo_test".into()],
    };
    let cid = store.put(CARGO_LOCAL_FIXTURE, &candidate).unwrap();
    durable::exercise(
        &store,
        &t.path().join("state"),
        &repo,
        &cid,
        [&m, &l],
        [&nm, &nl],
    )
    .unwrap();
    assert_eq!(fs::read(repo.join("src/lib.rs")).unwrap(), lib);
    assert!(!repo.join("target").exists());
    eprintln!(
        "PASS distinct signed local Cargo fixture; actual offline metadata, exact selected resolver, both tests, semantic pair and durable recovery"
    );
}

mod durable;

pub(crate) mod portal_fixture;
