//! Narrow pnpm v9 pair verification. No package manager invocation or approval
//! until the independent runtime/registry execution controls are qualified.
use crate::{Result, approval::Change, npm, repository::LIMIT, resolution::LockDelta};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Exact version metadata from a separately authorized and verified public
/// npm catalog. Fixture values are never an authorization to execute.
pub type Catalog = BTreeMap<String, Value>;
type Direct = BTreeMap<(String, String), String>;

fn map(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| "Expected object in pnpm upgrade input".into())
}
fn fields(v: &Value, allowed: &[&str]) -> Result<()> {
    if map(v)?.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err("Unsupported pnpm lock metadata".into());
    }
    Ok(())
}
fn forbidden(v: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|k| v.get(*k).is_some())
}
fn named_version(key: &str) -> Result<(&str, &str)> {
    key.rsplit_once('@')
        .filter(|(n, v)| {
            npm::package_name(n) && npm::stable(v).is_some_and(|x| x.to_string() == *v)
        })
        .ok_or_else(|| "Only canonical stable public package keys are supported".into())
}
fn version_for_range(declaration: &Value, version: &str) -> bool {
    declaration
        .as_str()
        .and_then(npm::range)
        .is_some_and(|r| npm::stable(version).is_some_and(|v| r.satisfies(&v)))
}
fn bounded(raw: &[u8]) -> Result<()> {
    if raw.is_empty() || raw.len() > LIMIT {
        return Err("Upgrade input exceeds safe size".into());
    }
    Ok(())
}

/// JSON duplicate keys are forbidden rather than relying on parser-specific
/// last-wins semantics for dependency declarations.
pub(crate) fn strict_json(raw: &[u8]) -> Result<Value> {
    use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    struct Strict(Value);
    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Strict;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("JSON value with unique keys")
                }
                fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Strict, E> {
                    Ok(Strict(Value::Bool(v)))
                }
                fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_unit<E: de::Error>(self) -> std::result::Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Strict, A::Error> {
                    let mut out = Vec::new();
                    while let Some(v) = a.next_element::<Strict>()? {
                        out.push(v.0);
                    }
                    Ok(Strict(Value::Array(out)))
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Strict, A::Error> {
                    let mut out = Map::new();
                    while let Some((k, v)) = a.next_entry::<String, Strict>()? {
                        if out.insert(k, v.0).is_some() {
                            return Err(de::Error::custom("Duplicate JSON key"));
                        }
                    }
                    Ok(Strict(Value::Object(out)))
                }
            }
            d.deserialize_any(V)
        }
    }
    bounded(raw)?;
    Ok(serde_json::from_slice::<Strict>(raw)?.0)
}
fn manifest(raw: &[u8]) -> Result<Value> {
    let m = strict_json(raw)?;
    map(&m)?;
    if forbidden(
        &m,
        &[
            "workspaces",
            "pnpm",
            "overrides",
            "resolutions",
            "optionalDependencies",
            "peerDependencies",
            "peerDependenciesMeta",
            "bundleDependencies",
            "bundledDependencies",
            "publishConfig",
            "config",
            "trustedDependencies",
            "devEngines",
        ],
    ) || m.get("packageManager").is_some_and(|v| {
        v.as_str()
            .and_then(|s| s.strip_prefix("pnpm@"))
            .and_then(npm::stable)
            .is_none_or(|v| v.major != 9)
    }) {
        return Err("Unsupported pnpm project configuration; simple root pnpm v9 only".into());
    }
    Ok(m)
}
fn child_map<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Map<String, Value>>> {
    v.get(key).map(map).transpose()
}
fn prove_entry(key: &str, package: &Value, proof: &Value) -> Result<()> {
    let (n, v) = named_version(key)?;
    fields(
        package,
        &[
            "resolution",
            "engines",
            "cpu",
            "os",
            "libc",
            "hasBin",
            "deprecated",
        ],
    )?;
    if proof.get("name").and_then(Value::as_str) != Some(n)
        || proof.get("version").and_then(Value::as_str) != Some(v)
        || forbidden(
            proof,
            &[
                "optionalDependencies",
                "peerDependencies",
                "peerDependenciesMeta",
                "bundleDependencies",
                "bundledDependencies",
            ],
        )
    {
        return Err("Missing matching uncomplicated public catalog metadata".into());
    }
    if package.get("engines") != proof.get("engines")
        || proof.get("scripts").is_some_and(|s| {
            ["preinstall", "install", "postinstall", "prepare"]
                .iter()
                .any(|k| s.get(k).is_some())
        })
    {
        return Err(
            "Public engine or lifecycle metadata cannot qualify narrow pnpm upgrade".into(),
        );
    }
    let dist = proof.get("dist").ok_or("Missing public dist proof")?;
    let integrity = dist
        .get("integrity")
        .and_then(Value::as_str)
        .ok_or("Missing public integrity")?;
    let tarball = dist
        .get("tarball")
        .and_then(Value::as_str)
        .ok_or("Missing public tarball")?;
    if npm::evidence(
        &json!({"version":v,"integrity":integrity,"resolved":tarball}),
        n,
    ) != "public_npm"
    {
        return Err("Unverified public tarball proof".into());
    }
    let resolution = package
        .get("resolution")
        .ok_or("Missing pnpm package resolution")?;
    fields(resolution, &["integrity", "tarball"])?;
    if resolution.get("integrity").and_then(Value::as_str) != Some(integrity)
        || resolution
            .get("tarball")
            .is_some_and(|t| t.as_str() != Some(tarball))
    {
        return Err("Locked integrity or origin disagrees with public proof".into());
    }
    Ok(())
}
struct Pair {
    manifest: Value,
    lock: Value,
    direct: Direct,
}
impl Pair {
    fn parse(m: &[u8], l: &[u8], catalog: &Catalog) -> Result<Self> {
        bounded(l)?;
        // Narrow parser rejects anchors, aliases, tags and merges before YAML expansion.
        if l.iter().any(|b| matches!(b, b'&' | b'*' | b'!')) || l.windows(3).any(|w| w == b"<<:") {
            return Err("Unsupported YAML alias, tag or wildcard in narrow pnpm upgrade".into());
        }
        let manifest = manifest(m)?;
        // YAML Value rejects duplicate mapping keys and non-JSON values.
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_slice(l)?;
        let lock = serde_json::to_value(yaml)?;
        fields(
            &lock,
            &[
                "lockfileVersion",
                "settings",
                "importers",
                "packages",
                "snapshots",
            ],
        )?;
        if lock.get("lockfileVersion").and_then(Value::as_str) != Some("9.0") {
            return Err("Expected pnpm lock v9".into());
        }
        if let Some(s) = lock.get("settings") {
            fields(s, &["autoInstallPeers", "excludeLinksFromLockfile"])?;
            if map(s)?.values().any(|v| !v.is_boolean()) {
                return Err("Invalid pnpm settings".into());
            }
        }
        let importers = map(lock.get("importers").ok_or("Missing importers")?)?;
        if importers.len() != 1 {
            return Err("Shared pnpm workspaces are report-only".into());
        }
        let importer = importers.get(".").ok_or("Missing root importer")?;
        fields(importer, &["dependencies", "devDependencies"])?;
        let packages = map(lock.get("packages").ok_or("Missing packages")?)?;
        let snapshots = map(lock.get("snapshots").ok_or("Missing snapshots")?)?;
        if packages.len() > 1000 || packages.keys().ne(snapshots.keys()) {
            return Err("Unsupported pnpm package/snapshot coverage".into());
        }
        let mut direct = BTreeMap::new();
        let mut names = BTreeSet::new();
        let mut reachable = Vec::new();
        for cat in ["dependencies", "devDependencies"] {
            let declared = child_map(&manifest, cat)?;
            let locked = child_map(importer, cat)?;
            if declared.map_or(0, Map::len) != locked.map_or(0, Map::len) {
                return Err("Root importer does not match manifest".into());
            }
            for (n, spec) in declared.into_iter().flatten() {
                if !npm::package_name(n) || !names.insert(n) {
                    return Err("Ambiguous direct dependency".into());
                }
                let row = locked
                    .and_then(|m| m.get(n))
                    .ok_or("Missing root dependency lock")?;
                fields(row, &["specifier", "version"])?;
                let version = row
                    .get("version")
                    .and_then(Value::as_str)
                    .ok_or("Missing locked version")?;
                let key = format!("{n}@{version}");
                named_version(&key)?;
                if row.get("specifier") != Some(spec)
                    || !version_for_range(spec, version)
                    || !packages.contains_key(&key)
                {
                    return Err("Root locked direct dependency is unsupported".into());
                }
                direct.insert((cat.to_owned(), n.clone()), version.to_owned());
                reachable.push(key);
            }
        }
        for (key, pkg) in packages {
            let proof = catalog
                .get(key)
                .ok_or("Public proof missing for a locked package")?;
            prove_entry(key, pkg, proof)?;
            let snap = snapshots.get(key).ok_or("Missing snapshot")?;
            fields(snap, &["dependencies"])?;
            let deps = child_map(proof, "dependencies")?;
            let actual = child_map(snap, "dependencies")?;
            if deps.map_or(0, Map::len) != actual.map_or(0, Map::len) {
                return Err("Snapshot graph differs from public proof".into());
            }
            for (n, spec) in deps.into_iter().flatten() {
                let version = actual
                    .and_then(|m| m.get(n))
                    .and_then(Value::as_str)
                    .ok_or("Unresolved transitive dependency")?;
                let dependency = format!("{n}@{version}");
                if !version_for_range(spec, version)
                    || named_version(&dependency).is_err()
                    || !packages.contains_key(&dependency)
                {
                    return Err("Unsupported transitive package reference".into());
                }
            }
        }
        let mut seen = BTreeSet::new();
        while let Some(k) = reachable.pop() {
            if !seen.insert(k.clone()) {
                continue;
            }
            if let Some(deps) = child_map(&snapshots[&k], "dependencies")? {
                for (n, v) in deps {
                    reachable.push(format!(
                        "{n}@{}",
                        v.as_str().ok_or("Invalid snapshot reference")?
                    ));
                }
            }
        }
        if seen.len() != packages.len() {
            return Err("Unreachable lock entries prevent safe verification".into());
        }
        Ok(Self {
            manifest,
            lock,
            direct,
        })
    }
}
fn expected(before: &Pair, selections: &[Change]) -> Result<Value> {
    if selections.is_empty() || selections.len() > 100 {
        return Err("Select 1 to 100 packages".into());
    }
    let mut m = before.manifest.clone();
    let mut seen = BTreeSet::new();
    for x in selections {
        let key = (x.category.clone(), x.name.clone());
        let declared = before
            .manifest
            .get(&x.category)
            .and_then(|v| v.get(&x.name))
            .and_then(Value::as_str);
        let original = npm::stable(&x.from).ok_or("Unsupported source version")?;
        let target = npm::stable(&x.target)
            .filter(|v| v.to_string() == x.target)
            .ok_or("Invalid target")?;
        if !seen.insert(key.clone())
            || x.id != format!("{}:{}", x.category, x.name)
            || declared != Some(&x.declared)
            || before.direct.get(&key) != Some(&x.from)
            || target <= original
        {
            return Err("Selection does not match approved locked direct dependency".into());
        }
        let field = m
            .get_mut(&x.category)
            .and_then(|v| v.get_mut(&x.name))
            .ok_or("Missing direct declaration")?;
        *field = Value::String(x.target.clone());
    }
    Ok(m)
}
pub fn prepare_manifest(
    m: &[u8],
    l: &[u8],
    selections: &[Change],
    catalog: &Catalog,
) -> Result<Vec<u8>> {
    let before = Pair::parse(m, l, catalog)?;
    Ok(serde_json::to_vec_pretty(&expected(&before, selections)?)?)
}
pub fn verify_pair(
    m: &[u8],
    l: &[u8],
    next_m: &[u8],
    next_l: &[u8],
    selections: &[Change],
    catalog: &Catalog,
) -> Result<Vec<LockDelta>> {
    let before = Pair::parse(m, l, catalog)?;
    let after = Pair::parse(next_m, next_l, catalog)?;
    if expected(&before, selections)? != after.manifest
        || before.lock.get("settings") != after.lock.get("settings")
    {
        return Err("Manifest or lock settings changed beyond approval".into());
    }
    for ((cat, n), old) in &before.direct {
        let wanted = selections
            .iter()
            .find(|x| x.category == *cat && x.name == *n)
            .map_or(old, |x| &x.target);
        if after.direct.get(&(cat.clone(), n.clone())) != Some(wanted) {
            return Err(
                "Unapproved direct resolution changed or selected target unresolved".into(),
            );
        }
    }
    let mut delta = Vec::new();
    for section in ["packages", "snapshots"] {
        let a = map(&before.lock[section])?;
        let b = map(&after.lock[section])?;
        for k in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            if a.get(k) == b.get(k) {
                continue;
            }
            let (_, v) = named_version(k)?;
            delta.push(LockDelta {
                path: format!("{section}/{k}"),
                before: a.contains_key(k).then(|| v.into()),
                after: b.contains_key(k).then(|| v.into()),
                metadata_changed: a.contains_key(k) && b.contains_key(k),
            });
        }
    }
    // Root importer changes are constrained by exact manifest and direct checks,
    // but still reflected explicitly in the reviewed delta.
    for x in selections {
        delta.push(LockDelta {
            path: format!("importers/./{}/{}", x.category, x.name),
            before: Some(x.from.clone()),
            after: Some(x.target.clone()),
            metadata_changed: false,
        });
    }
    delta.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(delta)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    fn proof(name: &str, version: &str, deps: Value, salt: u8) -> Value {
        json!({"name":name,"version":version,"dependencies":deps,"dist":{"tarball":format!("https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"),"integrity":format!("sha512-{}",STANDARD.encode([salt;64]))}})
    }
    pub(crate) type Fixture = (Catalog, Vec<Change>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    pub(crate) fn fixture() -> Fixture {
        let c = Catalog::from([
            (
                "a@1.0.0".into(),
                proof("a", "1.0.0", json!({"t":"^1.0.0"}), 1),
            ),
            (
                "a@1.1.0".into(),
                proof("a", "1.1.0", json!({"t":"^2.0.0"}), 2),
            ),
            ("t@1.0.0".into(), proof("t", "1.0.0", json!({}), 3)),
            ("t@2.0.0".into(), proof("t", "2.0.0", json!({}), 4)),
            ("keep@2.0.0".into(), proof("keep", "2.0.0", json!({}), 5)),
            ("keep@2.1.0".into(), proof("keep", "2.1.0", json!({}), 6)),
        ]);
        let pair = |av: &str, tv: &str, kv: &str, a_spec: &str| {
            let root = json!({"dependencies":{"a":{"specifier":a_spec,"version":av},"keep":{"specifier":"^2.0.0","version":kv}}});
            let mut packages = Map::new();
            let mut snapshots = Map::new();
            for (name, v) in [("a", av), ("t", tv), ("keep", kv)] {
                let key = format!("{name}@{v}");
                packages.insert(
                    key.clone(),
                    json!({"resolution":{"integrity":c[&key]["dist"]["integrity"]}}),
                );
                snapshots.insert(
                    key,
                    if name == "a" {
                        json!({"dependencies":{"t":tv}})
                    } else {
                        json!({})
                    },
                );
            }
            serde_yaml_ng::to_string(&json!({"lockfileVersion":"9.0","settings":{"autoInstallPeers":true,"excludeLinksFromLockfile":false},"importers":{".":root},"packages":packages,"snapshots":snapshots})).unwrap().into_bytes()
        };
        let b =
            br#"{"packageManager":"pnpm@9.15.9","dependencies":{"a":"^1.0.0","keep":"^2.0.0"}}"#
                .to_vec();
        let a = br#"{"packageManager":"pnpm@9.15.9","dependencies":{"a":"1.1.0","keep":"^2.0.0"}}"#
            .to_vec();
        let before = pair("1.0.0", "1.0.0", "2.0.0", "^1.0.0");
        let after = pair("1.1.0", "2.0.0", "2.0.0", "1.1.0");
        let change = Change {
            id: "dependencies:a".into(),
            category: "dependencies".into(),
            name: "a".into(),
            from: "1.0.0".into(),
            declared: "^1.0.0".into(),
            target: "1.1.0".into(),
            update_type: "minor".into(),
        };
        (c, vec![change], b, before, a, after)
    }
    fn edit(l: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v: Value = serde_yaml_ng::from_slice(l).unwrap();
        f(&mut v);
        serde_yaml_ng::to_string(&v).unwrap().into_bytes()
    }
    #[test]
    fn exact_pnpm_pair_transitive_delta_and_implicit_proofs() {
        let (c, ch, m, l, nm, nl) = fixture();
        assert_eq!(
            strict_json(&prepare_manifest(&m, &l, &ch, &c).unwrap()).unwrap(),
            strict_json(&nm).unwrap()
        );
        let d = verify_pair(&m, &l, &nm, &nl, &ch, &c).unwrap();
        assert_eq!(d.len(), 9);
        assert!(
            d.iter()
                .any(|x| x.path == "packages/t@2.0.0" && x.after.as_deref() == Some("2.0.0"))
        );
        assert!(d.iter().any(
            |x| x.path == "importers/./dependencies/a" && x.before.as_deref() == Some("1.0.0")
        ));
    }
    #[test]
    fn bad_provenance_scope_refs_and_unapproved_changes_fail_closed() {
        let (mut c, ch, m, l, nm, nl) = fixture();
        assert!(verify_pair(&m, &l, &nm, &nl, &ch, &Catalog::new()).is_err());
        let drift = edit(&nl, |v| {
            v["importers"]["."]["dependencies"]["keep"]["version"] = json!("2.1.0");
            for k in ["packages", "snapshots"] {
                let old = v[k].as_object_mut().unwrap().remove("keep@2.0.0").unwrap();
                v[k]["keep@2.1.0"] = old;
            }
            v["packages"]["keep@2.1.0"]["resolution"]["integrity"] =
                c["keep@2.1.0"]["dist"]["integrity"].clone();
        });
        assert!(verify_pair(&m, &l, &nm, &drift, &ch, &c).is_err());
        for bad in [
            edit(&nl, |v| v["importers"]["extra"] = json!({})),
            edit(&nl, |v| {
                v["packages"]["a@1.1.0"]["resolution"]["tarball"] =
                    json!("https://attacker.invalid/a.tgz")
            }),
            edit(&nl, |v| {
                v["snapshots"]["a@1.1.0"]["dependencies"]["t"] = json!("file:../x")
            }),
            edit(&nl, |v| v["settings"]["autoInstallPeers"] = json!(false)),
        ] {
            assert!(verify_pair(&m, &l, &nm, &bad, &ch, &c).is_err());
        }
        c.remove("t@2.0.0");
        assert!(verify_pair(&m, &l, &nm, &nl, &ch, &c).is_err());
        let duplicate = br#"{"dependencies":{"a":"1.0.0","a":"^1.0.0","keep":"^2.0.0"}}"#;
        assert!(prepare_manifest(duplicate, &l, &ch, &c).is_err());
        let duplicate_yaml = [b"lockfileVersion: '9.0'\n".as_slice(), l.as_slice()].concat();
        assert!(prepare_manifest(&m, &duplicate_yaml, &ch, &c).is_err());
    }
    #[test]
    fn signed_candidate_review_rejects_tampering_drift_and_runtime() {
        use crate::{repository, state::Store, upgrade};
        use std::fs;
        let (c, ch, m, l, nm, nl) = fixture();
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        fs::write(repo.join("package.json"), &m).unwrap();
        fs::write(repo.join("pnpm-lock.yaml"), &l).unwrap();
        repository::git(&repo, &["add", "package.json", "pnpm-lock.yaml"]).unwrap();
        repository::git(&repo, &["commit", "-m", "synthetic fixture"]).unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let (id, review) =
            upgrade::record_pnpm_review(&store, &repo, "main", &nm, &nl, &ch, &c).unwrap();
        assert_eq!(
            upgrade::verify_pnpm_review(&store, &id, &nm, &nl, &c).unwrap(),
            review
        );
        assert!(upgrade::verify_pnpm_review(&store, &id, &m, &nl, &c).is_err());
        let mut changed = c.clone();
        changed.insert("unused@1.0.0".into(), json!({}));
        assert!(upgrade::verify_pnpm_review(&store, &id, &nm, &nl, &changed).is_err());
        let file = t
            .path()
            .join("state")
            .join("upgrade-reviews-v1")
            .join(format!("{id}.json"));
        let raw = fs::read(&file).unwrap();
        let mut forged: Value = serde_json::from_slice(&raw).unwrap();
        forged["body"]["status"] = json!("approved");
        fs::write(&file, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(upgrade::verify_pnpm_review(&store, &id, &nm, &nl, &c).is_err());
        fs::write(&file, raw).unwrap();
        fs::write(repo.join("package.json"), b"{}").unwrap();
        assert!(upgrade::verify_pnpm_review(&store, &id, &nm, &nl, &c).is_err());
    }
}
