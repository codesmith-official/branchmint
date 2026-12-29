//! Dormant narrow root Cargo review prototype. Native Cargo resolves; this
//! module only checks the exact before/after pair and native metadata graph.
use crate::{
    Result, npm,
    repository::{self, LIMIT, Scope},
    scan,
    upgrade_pnpm::strict_json,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use toml_edit::{DocumentMut, Item, Table};
const SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
#[derive(Clone, Debug, PartialEq, Eq)]
struct Manifest {
    package: BTreeMap<String, String>,
    direct: BTreeMap<String, String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Locked {
    version: String,
    checksum: Option<String>,
    dependencies: BTreeSet<String>,
}
type Locks = BTreeMap<String, Locked>;
type Catalog = BTreeMap<(String, String), String>;
fn stable(s: &str) -> bool {
    npm::stable(s).is_some_and(|v| v.to_string() == s)
}
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn checksum(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn document(bytes: &[u8]) -> Result<DocumentMut> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("Cargo TOML size limit".into());
    }
    Ok(std::str::from_utf8(bytes)?.parse()?)
}
fn field<'a>(t: &'a Table, k: &str) -> Result<&'a str> {
    t.get(k)
        .and_then(Item::as_str)
        .ok_or_else(|| "Missing simple Cargo field".into())
}
fn manifest(bytes: &[u8]) -> Result<Manifest> {
    let d = document(bytes)?;
    let root = d.as_table();
    if root
        .iter()
        .any(|(k, _)| !matches!(k, "package" | "dependencies"))
    {
        return Err("Unsupported Cargo workspace/build/feature/source/target configuration".into());
    }
    let p = root
        .get("package")
        .and_then(Item::as_table)
        .ok_or("Missing Cargo package")?;
    if !name(field(p, "name")?)
        || !stable(field(p, "version")?)
        || !matches!(field(p, "edition")?, "2021" | "2024")
        || p.get("publish").and_then(Item::as_bool) != Some(false)
    {
        return Err("Narrow nonpublished Cargo project required".into());
    }
    let mut package = BTreeMap::new();
    for (k, v) in p.iter() {
        if !matches!(k, "name" | "version" | "edition" | "publish") {
            return Err("Unsupported Cargo package configuration".into());
        }
        let value = if k == "publish" {
            String::from("false")
        } else {
            v.as_str()
                .ok_or("Cargo string package field required")?
                .into()
        };
        package.insert(k.into(), value);
    }
    let deps = root
        .get("dependencies")
        .and_then(Item::as_table)
        .ok_or("Missing Cargo direct dependencies")?;
    let mut direct = BTreeMap::new();
    for (k, v) in deps.iter() {
        let version = v
            .as_str()
            .and_then(|s| s.strip_prefix('='))
            .filter(|v| stable(v))
            .ok_or("Exact stable Cargo dependency pin required")?;
        if !name(k) || k == package["name"] || direct.insert(k.into(), version.into()).is_some() {
            return Err("Invalid Cargo dependency identity".into());
        }
    }
    if direct.is_empty() || direct.len() > 40 {
        return Err("Cargo direct scope size limit".into());
    }
    Ok(Manifest { package, direct })
}
fn lock(bytes: &[u8], m: &Manifest, approved: &Catalog) -> Result<Locks> {
    let d = document(bytes)?;
    let t = d.as_table();
    if t.get("version").and_then(Item::as_integer) != Some(4)
        || t.iter().any(|(k, _)| !matches!(k, "version" | "package"))
    {
        return Err("Exact Cargo lock v4 required".into());
    }
    let a = t
        .get("package")
        .and_then(Item::as_array_of_tables)
        .ok_or("Missing Cargo lock packages")?;
    if a.len() != m.direct.len() + 1 {
        return Err("Transitive/ambiguous Cargo graph remains unsupported".into());
    }
    let mut locks = Locks::new();
    for p in a.iter() {
        let n = field(p, "name")?;
        let v = field(p, "version")?;
        if !name(n)
            || !stable(v)
            || locks.contains_key(n)
            || p.iter().any(|(k, _)| {
                !matches!(
                    k,
                    "name" | "version" | "source" | "checksum" | "dependencies"
                )
            })
        {
            return Err("Invalid or ambiguous Cargo lock record".into());
        }
        let mut dependencies = BTreeSet::new();
        if let Some(x) = p.get("dependencies") {
            for dep in x
                .as_array()
                .ok_or("Invalid Cargo lock dependency list")?
                .iter()
            {
                let dep = dep
                    .as_str()
                    .filter(|n| name(n))
                    .ok_or("Ambiguous Cargo dependency identifier")?;
                if !dependencies.insert(dep.to_string()) {
                    return Err("Duplicate Cargo dependency edge".into());
                }
            }
        }
        let c = if n == m.package["name"] {
            if v != m.package["version"]
                || p.get("source").is_some()
                || p.get("checksum").is_some()
                || dependencies != m.direct.keys().cloned().collect()
            {
                return Err("Cargo root lock binding differs".into());
            }
            None
        } else {
            if m.direct.get(n).map(String::as_str) != Some(v)
                || field(p, "source")? != SOURCE
                || !dependencies.is_empty()
            {
                return Err("Unsupported Cargo locked source/graph".into());
            }
            let c = field(p, "checksum")?;
            if !checksum(c) || approved.get(&(n.into(), v.into())).map(String::as_str) != Some(c) {
                return Err("Independent exact Cargo checksum proof required".into());
            }
            Some(c.into())
        };
        locks.insert(
            n.into(),
            Locked {
                version: v.into(),
                checksum: c,
                dependencies,
            },
        );
    }
    Ok(locks)
}
fn graph(bytes: &[u8], m: &Manifest, l: &Locks) -> Result<()> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("Cargo metadata size limit".into());
    }
    let v = strict_json(bytes)?;
    let packages = v
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("Cargo metadata packages unavailable")?;
    if packages.len() != l.len() {
        return Err("Cargo metadata package scope differs".into());
    }
    let mut ids = BTreeMap::new();
    let mut found = BTreeSet::new();
    for p in packages {
        let n = p["name"].as_str().ok_or("Malformed Cargo metadata name")?;
        let id = p["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 4096)
            .ok_or("Malformed Cargo metadata id")?;
        let r = l.get(n).ok_or("Unapproved Cargo metadata package")?;
        if !found.insert(n.to_owned())
            || ids.insert(id.to_owned(), n.to_owned()).is_some()
            || p["version"].as_str() != Some(&r.version)
        {
            return Err("Cargo metadata identity differs".into());
        }
        let root = n == m.package["name"];
        if (root && !p["source"].is_null()) || (!root && p["source"].as_str() != Some(SOURCE)) {
            return Err("Cargo metadata source differs".into());
        }
        let deps = p["dependencies"]
            .as_array()
            .ok_or("Cargo metadata dependencies unavailable")?;
        if root && deps.len() != r.dependencies.len() {
            return Err("Cargo metadata dependency scope differs".into());
        }
        let mut seen = BTreeSet::new();
        for d in deps {
            let dep = d["name"]
                .as_str()
                .ok_or("Cargo metadata dependency name missing")?;
            // Native metadata includes a dependency crate's own development
            // declarations and optional inactive features even when they are
            // absent from the resolved lock graph. They are not root edges.
            // The exact resolve nodes below must still prove no active edges.
            if !root {
                if !name(dep)
                    || d["source"].as_str() != Some(SOURCE)
                    || !(d["kind"].as_str() == Some("dev")
                        || (d["kind"].is_null() && d["optional"] == true))
                {
                    return Err("Cargo dependency has unsupported active source or graph".into());
                }
                continue;
            }
            if !seen.insert(dep.to_owned())
                || !r.dependencies.contains(dep)
                || d["req"].as_str() != m.direct.get(dep).map(|x| format!("={x}")).as_deref()
                || d["source"].as_str() != Some(SOURCE)
                || !d["kind"].is_null()
                || !d["rename"].is_null()
                || d["optional"] != false
                || !d["target"].is_null()
                || !d["registry"].is_null()
                || d["features"].as_array().is_none_or(|a| !a.is_empty())
            {
                return Err("Unsupported Cargo metadata dependency declaration".into());
            }
        }
        if p["targets"].as_array().is_none_or(|targets| {
            targets.is_empty()
                || targets.iter().any(|x| {
                    x["kind"].as_array().is_none_or(|k| {
                        k.iter().any(|kind| {
                            matches!(kind.as_str(), Some("custom-build" | "proc-macro"))
                        })
                    })
                })
        }) {
            return Err(
                "Cargo build scripts/procedural macros require separate qualification".into(),
            );
        }
    }
    let resolve = v
        .get("resolve")
        .and_then(Value::as_object)
        .ok_or("Cargo metadata resolve graph missing")?;
    let root = resolve
        .get("root")
        .and_then(Value::as_str)
        .and_then(|i| ids.get(i))
        .ok_or("Cargo metadata root missing")?;
    if root != &m.package["name"] {
        return Err("Cargo metadata root differs".into());
    }
    let nodes = resolve
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("Cargo metadata nodes missing")?;
    if nodes.len() != l.len() {
        return Err("Cargo metadata resolve scope differs".into());
    }
    let mut seen = BTreeSet::new();
    for node in nodes {
        let n = node["id"]
            .as_str()
            .and_then(|i| ids.get(i))
            .ok_or("Unknown Cargo resolved node")?;
        if !seen.insert(n.clone()) {
            return Err("Duplicate Cargo resolved node".into());
        }
        let actual = node["dependencies"]
            .as_array()
            .ok_or("Cargo resolved dependencies missing")?
            .iter()
            .map(|x| {
                x.as_str()
                    .and_then(|i| ids.get(i))
                    .cloned()
                    .ok_or("Unknown Cargo resolved dependency")
            })
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        if actual != l[n].dependencies {
            return Err("Cargo resolved closure differs".into());
        }
    }
    Ok(())
}

/// Dormant exact committed single-root detector. No production scan or portal routing.
pub enum Detection {
    Absent,
    Unsupported(&'static str),
    Root(CommittedCargo),
}
pub struct CommittedCargo {
    scope: Scope,
    manifest: Vec<u8>,
    lock: Vec<u8>,
}
impl CommittedCargo {
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }
    pub fn lock(&self) -> &[u8] {
        &self.lock
    }
}
fn fresh(scope: &Scope) -> Result<()> {
    if repository::scope(&scope.repo, &scope.branch)? != *scope
        || scope.dirty
        || scope.checked_out.as_deref() != Some(scope.branch.as_str())
    {
        return Err("Cargo local report requires exact clean selected commit".into());
    }
    Ok(())
}
pub fn inspect_committed(scope: &Scope) -> Result<Detection> {
    fresh(scope)?;
    let raw = repository::git(&scope.repo, &["ls-tree", "-r", "-z", &scope.commit])?;
    let (mut has_m, mut has_l, mut other, mut blocked) = (false, false, false, false);
    for record in raw.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let i = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("Invalid tracked tree")?;
        let (header, path) = (&record[..i], std::str::from_utf8(&record[i + 1..])?);
        let leaf = path.rsplit('/').next().unwrap_or("");
        if path == "Cargo.toml" || path == "Cargo.lock" {
            if !(header.starts_with(b"100644 blob ") || header.starts_with(b"100755 blob ")) {
                blocked = true;
            }
            if path == "Cargo.toml" {
                has_m = true
            } else {
                has_l = true
            }
        } else if matches!(leaf, "Cargo.toml" | "Cargo.lock") {
            other = true;
            blocked = true
        } else if matches!(leaf, "build.rs" | "rust-toolchain" | "rust-toolchain.toml")
            || path.split('/').any(|p| p == ".cargo" || p == "vendor")
        {
            blocked = true
        }
    }
    if !has_m && !has_l {
        return Ok(if other {
            Detection::Unsupported("Nested Cargo roots unsupported")
        } else {
            Detection::Absent
        });
    }
    if blocked || !has_m || !has_l {
        return Ok(Detection::Unsupported(
            "Missing root pair or unsupported Cargo build/workspace/config/vendor",
        ));
    }
    let manifest =
        repository::snapshot_file(scope, "Cargo.toml", false)?.ok_or("Missing Cargo manifest")?;
    let lock =
        repository::snapshot_file(scope, "Cargo.lock", false)?.ok_or("Missing Cargo lock")?;
    if manifest.len() > 64 * 1024 || lock.len() > 64 * 1024 {
        return Ok(Detection::Unsupported(
            "Cargo pair exceeds local report size bounds",
        ));
    }
    fresh(scope)?;
    Ok(Detection::Root(CommittedCargo {
        scope: scope.clone(),
        manifest,
        lock,
    }))
}
#[derive(Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ReportRow {
    pub name: String,
    pub declared: String,
    pub locked: String,
    pub status: &'static str,
}
#[derive(Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub branch: String,
    pub commit: String,
    pub root_package: String,
    pub manifest_sha256: String,
    pub lock_sha256: String,
    pub runtime_sha256: String,
    pub native_evidence_sha256: String,
    pub rows: Vec<ReportRow>,
    pub status: &'static str,
    pub update_lookup_performed: bool,
    pub upgrade_eligible: bool,
}
/// Only trusted internal driver evidence; never parse this from host requests.
/// Runtime and exact cached archive/index checksum catalog are independently
/// reviewed by caller, raw native output captured from unchanged isolated pair.
pub struct Evidence<'a> {
    pub manifest: &'a [u8],
    pub lock: &'a [u8],
    pub metadata: &'a [u8],
    pub snapshot: &'a Path,
    pub cache: &'a Path,
    pub target: &'a Path,
    pub runtime_sha256: &'a str,
}
fn path_exact(value: &Value, p: &Path) -> bool {
    value.as_str().map(Path::new) == Some(p)
}
fn native_paths(raw: &[u8], m: &Manifest, e: &Evidence<'_>) -> Result<()> {
    let v = strict_json(raw)?;
    if v["version"] != 1
        || !path_exact(&v["workspace_root"], e.snapshot)
        || !path_exact(&v["target_directory"], e.target)
    {
        return Err("Cargo native workspace/target path differs".into());
    }
    let packages = v["packages"]
        .as_array()
        .ok_or("Missing native package records")?;
    let root_id = format!(
        "path+{}#{}@{}",
        url::Url::from_file_path(e.snapshot).map_err(|_| "Invalid snapshot path")?,
        m.package["name"],
        m.package["version"]
    );
    if v["workspace_members"] != serde_json::json!([root_id])
        || v["workspace_default_members"] != serde_json::json!([root_id])
    {
        return Err("Cargo native workspace membership differs".into());
    }
    for p in packages {
        let n = p["name"].as_str().ok_or("Missing package name")?;
        let version = p["version"].as_str().ok_or("Missing package version")?;
        let (dir, id) = if n == m.package["name"] {
            (e.snapshot.to_path_buf(), root_id.clone())
        } else {
            (
                e.cache
                    .join("registry/src/index.crates.io-1949cf8c6b5b557f")
                    .join(format!("{n}-{version}")),
                format!("{SOURCE}#{n}@{version}"),
            )
        };
        if p["id"].as_str() != Some(id.as_str())
            || !path_exact(&p["manifest_path"], &dir.join("Cargo.toml"))
        {
            return Err("Cargo native manifest/package identity differs".into());
        }
        for t in p["targets"]
            .as_array()
            .ok_or("Missing native target records")?
        {
            let src = t["src_path"]
                .as_str()
                .map(Path::new)
                .ok_or("Missing native target path")?;
            let rel = src
                .strip_prefix(&dir)
                .map_err(|_| "Native source path escaped reviewed package")?;
            if rel.as_os_str().is_empty()
                || rel.components().any(|c| !matches!(c, Component::Normal(_)))
            {
                return Err("Unsafe native source path".into());
            }
        }
    }
    Ok(())
}
pub fn verify_native_report(
    source: &CommittedCargo,
    e: &Evidence<'_>,
    approved: &BTreeMap<(String, String), String>,
) -> Result<Report> {
    fresh(&source.scope)?;
    if e.manifest != source.manifest
        || e.lock != source.lock
        || !checksum(e.runtime_sha256)
        || !e.snapshot.is_absolute()
        || !e.cache.is_absolute()
        || !e.target.is_absolute()
    {
        return Err("Cargo report source/runtime identity mismatch".into());
    }
    let m = manifest(e.manifest)?;
    let l = lock(e.lock, &m, approved)?;
    graph(e.metadata, &m, &l)?;
    native_paths(e.metadata, &m, e)?;
    let rows = m
        .direct
        .iter()
        .map(|(n, v)| ReportRow {
            name: n.clone(),
            declared: format!("={v}"),
            locked: v.clone(),
            status: "local_graph_only",
        })
        .collect();
    let proof = scan::hash(&serde_json::to_vec(&(
        e.runtime_sha256,
        scan::hash(e.manifest),
        scan::hash(e.lock),
        scan::hash(e.metadata),
    ))?);
    fresh(&source.scope)?;
    Ok(Report {
        branch: source.scope.branch.clone(),
        commit: source.scope.commit.clone(),
        root_package: m.package["name"].clone(),
        manifest_sha256: scan::hash(e.manifest),
        lock_sha256: scan::hash(e.lock),
        runtime_sha256: e.runtime_sha256.into(),
        native_evidence_sha256: proof,
        rows,
        status: "local_native_graph_verified_no_update_lookup",
        update_lookup_performed: false,
        upgrade_eligible: false,
    })
}

#[cfg(test)]
fn selected_pair(
    before: (&[u8], &[u8], &[u8]),
    after: (&[u8], &[u8], &[u8]),
    name: &str,
    target: &str,
    proofs: &Catalog,
) -> Result<Vec<String>> {
    let m = manifest(before.0)?;
    let n = manifest(after.0)?;
    let from = m
        .direct
        .get(name)
        .ok_or("Cargo selected direct dependency missing")?;
    if !stable(target) || npm::stable(target) <= npm::stable(from) {
        return Err("Selected Cargo version must be newer exact stable".into());
    }
    let mut expected = m.clone();
    expected.direct.insert(name.into(), target.into());
    if n != expected {
        return Err("Unapproved Cargo manifest change".into());
    }
    let l = lock(before.1, &m, proofs)?;
    let a = lock(after.1, &n, proofs)?;
    graph(before.2, &m, &l)?;
    graph(after.2, &n, &a)?;
    for (k, v) in &l {
        if k != name && a.get(k) != Some(v) {
            return Err("Unselected Cargo locked record changed".into());
        }
    }
    Ok(vec![
        "add".into(),
        format!("{name}@={target}"),
        "--offline".into(),
    ])
}
#[test]
fn actual_native_cargo_pair_and_metadata_review() {
    const M: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/before-Cargo.toml");
    const L: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/before-Cargo.lock");
    const G: &[u8] =
        include_bytes!("../tests/fixtures/cargo-native-2026-12-29/before-metadata-shape.json");
    const NM: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/after-Cargo.toml");
    const NL: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/after-Cargo.lock");
    const NG: &[u8] =
        include_bytes!("../tests/fixtures/cargo-native-2026-12-29/after-metadata-shape.json");
    let p = Catalog::from([
        (
            ("base64".into(), "0.22.1".into()),
            "72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6".into(),
        ),
        (
            ("base64".into(), "0.23.1".into()),
            "ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5".into(),
        ),
        (
            ("itoa".into(), "1.0.19".into()),
            "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4".into(),
        ),
    ]);
    assert_eq!(
        selected_pair((M, L, G), (NM, NL, NG), "base64", "0.23.1", &p).unwrap(),
        vec!["add", "base64@=0.23.1", "--offline"]
    );
    let bad = String::from_utf8(NM.to_vec())
        .unwrap()
        .replace("=1.0.19", "=1.0.18");
    assert!(selected_pair((M, L, G), (bad.as_bytes(), NL, NG), "base64", "0.23.1", &p).is_err());
    let bad = String::from_utf8(NL.to_vec())
        .unwrap()
        .replace(SOURCE, "registry+https://private.example.invalid/index");
    assert!(selected_pair((M, L, G), (NM, bad.as_bytes(), NG), "base64", "0.23.1", &p).is_err());
    let bad = String::from_utf8(NG.to_vec())
        .unwrap()
        .replace("0.23.1", "0.23.2");
    assert!(selected_pair((M, L, G), (NM, NL, bad.as_bytes()), "base64", "0.23.1", &p).is_err());
    let bad = String::from_utf8(NM.to_vec()).unwrap()
        + "\n[patch.crates-io]\nbase64={path=\"../other\"}\n";
    assert!(selected_pair((M, L, G), (bad.as_bytes(), NL, NG), "base64", "0.23.1", &p).is_err());
    let mut missing = p;
    missing.remove(&("base64".into(), "0.23.1".into()));
    assert!(selected_pair((M, L, G), (NM, NL, NG), "base64", "0.23.1", &missing).is_err());
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod native_fixture;

#[cfg(test)]
mod report_tests {
    use super::*;
    const M: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/before-Cargo.toml");
    const L: &[u8] = include_bytes!("../tests/fixtures/cargo-native-2026-12-29/before-Cargo.lock");
    fn repo(files: &[(&str, &[u8])]) -> Result<(tempfile::TempDir, Scope)> {
        let t = tempfile::tempdir()?;
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Synthetic"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            repository::git(t.path(), &args)?;
        }
        for (p, b) in files {
            let p = t.path().join(p);
            std::fs::create_dir_all(p.parent().ok_or("Missing path parent")?)?;
            std::fs::write(p, b)?;
        }
        repository::git(t.path(), &["add", "."])?;
        repository::git(t.path(), &["commit", "-m", "Cargo synthetic report"])?;
        let s = repository::scope(t.path(), "main")?;
        Ok((t, s))
    }
    #[test]
    fn detect_exact_root_refuse_missing_nested_and_config() -> Result<()> {
        let (_t, s) = repo(&[("README.md", b"synthetic")])?;
        assert!(matches!(inspect_committed(&s)?, Detection::Absent));
        let (_t, s) = repo(&[("Cargo.toml", M)])?;
        assert!(matches!(inspect_committed(&s)?, Detection::Unsupported(_)));
        let (_t, s) = repo(&[
            ("Cargo.toml", M),
            ("Cargo.lock", L),
            ("nested/Cargo.toml", M),
        ])?;
        assert!(matches!(inspect_committed(&s)?, Detection::Unsupported(_)));
        let (_t, s) = repo(&[
            ("Cargo.toml", M),
            ("Cargo.lock", L),
            (".cargo/config.toml", b"[net]\noffline=true\n"),
        ])?;
        assert!(matches!(inspect_committed(&s)?, Detection::Unsupported(_)));
        let (_t, s) = repo(&[
            ("Cargo.toml", M),
            ("Cargo.lock", L),
            ("build.rs", b"fn main(){}"),
        ])?;
        assert!(matches!(inspect_committed(&s)?, Detection::Unsupported(_)));
        let (t, s) = repo(&[("Cargo.toml", M), ("Cargo.lock", L)])?;
        let Detection::Root(root) = inspect_committed(&s)? else {
            panic!("Expected root")
        };
        assert_eq!(root.manifest(), M);
        assert_eq!(root.lock(), L);
        std::fs::write(t.path().join("Cargo.toml"), b"dirty")?;
        assert!(inspect_committed(&s).is_err());
        Ok(())
    }
    #[test]
    fn rejects_unapproved_checksum_and_manifest_override() -> Result<()> {
        let m = manifest(M)?;
        assert!(lock(L, &m, &BTreeMap::new()).is_err());
        let bad = format!(
            "{}\n[patch.crates-io]\nbase64 = {{ path = \"nonlocal\" }}\n",
            std::str::from_utf8(M)?
        );
        assert!(manifest(bad.as_bytes()).is_err());
        let bad = std::str::from_utf8(M)?.replace("=0.22.1", "0.22.1");
        assert!(manifest(bad.as_bytes()).is_err());
        Ok(())
    }
}
