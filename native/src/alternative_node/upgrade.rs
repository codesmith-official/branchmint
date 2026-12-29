//! Candidate-only manifest/lock preparation for narrow single-root text formats.
//! These commands are proposals, not run or certified: in an isolated clean
//! snapshot with a verified pinned executable and independently enforced
//! public-registry-only configuration, Yarn Classic may resolve with
//! `yarn install --ignore-scripts --non-interactive --registry https://registry.npmjs.org`,
//! then verify frozen lock with `yarn install --frozen-lockfile --ignore-scripts --non-interactive --registry https://registry.npmjs.org`.
//! Bun may resolve with `bun install --lockfile-only --ignore-scripts --registry https://registry.npmjs.org`,
//! then verify with `bun install --frozen-lockfile --ignore-scripts --registry https://registry.npmjs.org`.
//! Yarn Berry's proposed `YARN_ENABLE_SCRIPTS=false yarn install --mode=skip-build`
//! followed by `YARN_ENABLE_SCRIPTS=false yarn install --immutable --mode=skip-build`
//! is explicitly BLOCKED: its cache checksum cannot bind npm tarball SRI.
//! All proposed runtime flags require current exact-version/platform verification;
//! no command alone establishes supply-chain isolation, safe source config,
//! public package consent, authenticity, compatibility, or apply authorization.
use super::{Lock, checked, descriptor_name, descriptors, jsonc, public_url, scalar};
use crate::{Result, approval::Change, npm, resolution::LockDelta};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Pure pair verifier, not an executable package-manager runner. The caller
/// must independently guard configuration, workspaces, registry consent,
/// immutable snapshots and manager version before any isolated invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manager {
    Yarn,
    Bun,
}

/// Unlike serde_json::Value's normal last-key-wins decoding, reject duplicate
/// keys throughout both contracts; a manager may interpret duplicates differently.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a unique-key JSON-compatible value")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                Ok(Unique(
                    serde_json::Number::from_f64(v)
                        .ok_or_else(|| E::custom("Nonfinite number"))?
                        .into(),
                ))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(Unique(out.into()))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Map::new();
                while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("Duplicate key"));
                    }
                }
                Ok(Unique(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}
fn unique_json(raw: &str) -> Result<Value> {
    Ok(serde_json::from_str::<Unique>(raw)?.0)
}
fn safe_ranges(v: &Value) -> Result<()> {
    let obj = v.as_object().ok_or("Invalid dependency map")?;
    for (name, spec) in obj {
        if !npm::package_name(name) || spec.as_str().and_then(npm::range).is_none() {
            return Err("Non-registry or unresolved dependency specification".into());
        }
    }
    Ok(())
}
fn manifest(bytes: &[u8], manager: Manager) -> Result<(Value, u64)> {
    let v = unique_json(checked(bytes)?)?;
    let o = v.as_object().ok_or("Invalid package manifest")?;
    for k in [
        "workspaces",
        "overrides",
        "resolutions",
        "patchedDependencies",
        "catalog",
        "catalogs",
        "installConfig",
        "publishConfig",
        "peerDependencies",
        "peerDependenciesMeta",
        "bundledDependencies",
        "bundleDependencies",
        "trustedDependencies",
    ] {
        if o.contains_key(k) {
            return Err(
                "Unsupported workspace, configuration, override or peer dependency manifest".into(),
            );
        }
    }
    let spec = o
        .get("packageManager")
        .and_then(Value::as_str)
        .ok_or("An exact packageManager pin is required")?;
    let prefix = match manager {
        Manager::Yarn => "yarn@",
        Manager::Bun => "bun@",
    };
    let version = spec
        .strip_prefix(prefix)
        .filter(|s| npm::stable(s).is_some())
        .ok_or("Exact supported package manager pin required")?;
    let major = version
        .split('.')
        .next()
        .ok_or("Invalid packageManager")?
        .parse::<u64>()?;
    if !matches!((manager, major), (Manager::Yarn, 1..=4) | (Manager::Bun, 1)) {
        return Err("Unsupported pinned package manager version".into());
    }
    let mut names = BTreeSet::new();
    for cat in npm::WRITABLE {
        if let Some(map) = o.get(cat) {
            safe_ranges(map)?;
            for name in map.as_object().unwrap().keys() {
                if !names.insert(name) {
                    return Err("Package appears in multiple direct dependency categories".into());
                }
            }
        }
    }
    Ok((v, major))
}
type Records = BTreeMap<String, (Option<String>, Value)>;
fn put(records: &mut Records, k: String, ver: Option<String>, v: Value) -> Result<()> {
    if records.insert(k, (ver, v)).is_some() {
        return Err("Duplicate lock descriptor or metadata record".into());
    }
    Ok(())
}
fn descriptor(key: &str, berry: bool) -> Result<(&str, &str)> {
    let name = descriptor_name(key).ok_or("Unsupported non-registry descriptor")?;
    let raw = key
        .strip_prefix(name)
        .and_then(|s| s.strip_prefix('@'))
        .ok_or("Malformed descriptor")?;
    let range = if berry {
        raw.strip_prefix("npm:")
            .ok_or("Unsupported non-npm Berry descriptor")?
    } else {
        raw
    };
    if npm::range(range).is_none() {
        return Err("Unsupported non-registry descriptor range".into());
    }
    Ok((name, range))
}
fn classic_records(raw: &str) -> Result<Records> {
    let mut records = Records::new();
    let mut keys = Vec::new();
    let mut fields = Map::new();
    let mut section: Option<String> = None;
    fn flush(
        records: &mut Records,
        keys: &mut Vec<String>,
        fields: &mut Map<String, Value>,
    ) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let ver = fields
            .get("version")
            .and_then(Value::as_str)
            .ok_or("Missing Classic version")?;
        let parsed = npm::stable(ver).ok_or("Nonstable Classic version")?;
        for key in keys.drain(..) {
            let (name, range) = descriptor(&key, false)?;
            if !npm::range(range).unwrap().satisfies(&parsed)
                || public_url(
                    name,
                    ver,
                    fields.get("resolved").and_then(Value::as_str),
                    fields.get("integrity").and_then(Value::as_str),
                    true,
                ) != "public_npm"
            {
                return Err(
                    "Classic lock entry is not a strongly integrity-checked public npm resolution"
                        .into(),
                );
            }
            put(
                records,
                key,
                Some(ver.into()),
                Value::Object(fields.clone()),
            )?;
        }
        fields.clear();
        Ok(())
    }
    for line in raw.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut records, &mut keys, &mut fields)?;
            keys = descriptors(
                line.strip_suffix(':')
                    .ok_or("Malformed Classic descriptor")?,
            )?;
            section = None;
            continue;
        }
        if keys.is_empty() {
            return Err("Classic field outside record".into());
        }
        let depth = line.len() - line.trim_start_matches(' ').len();
        if depth == 2 {
            section = None;
            let rest = &line[2..];
            if let Some(key) = rest.strip_suffix(':') {
                if !["dependencies", "optionalDependencies"].contains(&key)
                    || fields.insert(key.into(), json!({})).is_some()
                {
                    return Err("Unsupported/duplicate Classic dependency metadata".into());
                }
                section = Some(key.into());
            } else {
                let (key, val) = rest.split_once(' ').ok_or("Malformed Classic property")?;
                if !["version", "resolved", "integrity"].contains(&key)
                    || fields
                        .insert(
                            key.into(),
                            Value::String(scalar(val).ok_or("Invalid Classic scalar")?),
                        )
                        .is_some()
                {
                    return Err("Unsupported/duplicate Classic property".into());
                }
            }
        } else if depth == 4 {
            let map = fields
                .get_mut(section.as_deref().ok_or("Unexpected Classic child field")?)
                .and_then(Value::as_object_mut)
                .ok_or("Invalid Classic dependency map")?;
            let rest = &line[4..];
            let (key, val) = rest.split_once(' ').ok_or("Malformed Classic dependency")?;
            let name = scalar(key).ok_or("Invalid Classic dependency name")?;
            let spec = scalar(val).ok_or("Invalid Classic dependency range")?;
            if !npm::package_name(&name)
                || npm::range(&spec).is_none()
                || map.insert(name, spec.into()).is_some()
            {
                return Err("Unsupported/duplicate Classic dependency".into());
            }
        } else {
            return Err("Unsupported Classic indentation".into());
        }
    }
    flush(&mut records, &mut keys, &mut fields)?;
    Ok(records)
}
fn berry_ranges(v: &Value) -> Result<Value> {
    let mut out = Map::new();
    for (name, value) in v.as_object().ok_or("Invalid Berry dependency map")? {
        let spec = value.as_str().ok_or("Invalid Berry dependency range")?;
        let range = spec.strip_prefix("npm:").unwrap_or(spec);
        if !npm::package_name(name) || npm::range(range).is_none() {
            return Err("Unsupported Berry dependency range".into());
        }
        out.insert(name.clone(), Value::String(range.into()));
    }
    Ok(Value::Object(out))
}
fn berry_records(raw: &str, manifest: &Value, major: u64) -> Result<Records> {
    let v = serde_yaml_ng::from_str::<Unique>(raw)?.0;
    let obj = v.as_object().ok_or("Invalid Berry lock")?;
    let meta = obj.get("__metadata").ok_or("Missing Berry lock metadata")?;
    if !matches!(
        (major, meta.get("version").and_then(Value::as_u64)),
        (2, Some(4)) | (3, Some(6)) | (4, Some(8 | 10))
    ) {
        return Err("Berry generation differs from packageManager pin".into());
    }
    let mut records = Records::new();
    put(&mut records, "__metadata".into(), None, meta.clone())?;
    let root_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| npm::package_name(s));
    let mut root_seen = false;
    for (keys, row) in obj {
        if keys == "__metadata" {
            continue;
        }
        let fields = row.as_object().ok_or("Invalid Berry lock record")?;
        // Reject unknown fields rather than silently ignoring alternate source/config metadata.
        if fields.keys().any(|k| {
            ![
                "version",
                "resolution",
                "checksum",
                "dependencies",
                "peerDependencies",
                "dependenciesMeta",
                "peerDependenciesMeta",
                "bin",
                "languageName",
                "linkType",
                "conditions",
            ]
            .contains(&k.as_str())
        }) {
            return Err("Unsupported Berry record metadata".into());
        }
        if let Some(deps) = row.get("dependencies") {
            berry_ranges(deps)?;
        }
        if let Some(deps) = row.get("peerDependencies") {
            berry_ranges(deps)?;
        }
        if root_name.is_some_and(|n| keys == &format!("{n}@workspace:.")) {
            if root_seen
                || row.get("resolution").and_then(Value::as_str) != Some(keys.as_str())
                || row.get("linkType").and_then(Value::as_str) != Some("soft")
                || row.get("checksum").is_some()
            {
                return Err("Unexpected Berry workspace".into());
            }
            let mut declared = Map::new();
            for cat in npm::WRITABLE {
                if let Some(d) = manifest.get(cat).and_then(Value::as_object) {
                    declared.extend(d.clone());
                }
            }
            let empty = json!({});
            if berry_ranges(row.get("dependencies").unwrap_or(&empty))? != Value::Object(declared) {
                return Err("Berry root metadata does not match declarations".into());
            }
            root_seen = true;
            put(&mut records, keys.clone(), None, row.clone())?;
            continue;
        }
        let ver = row
            .get("version")
            .and_then(Value::as_str)
            .ok_or("Missing Berry version")?;
        let parsed = npm::stable(ver).ok_or("Unsupported Berry version")?;
        if row.get("linkType").and_then(Value::as_str) != Some("hard") {
            return Err("Unsupported Berry link type".into());
        }
        let checksum = row
            .get("checksum")
            .and_then(Value::as_str)
            .ok_or("Missing Berry checksum")?;
        let hash = checksum.rsplit('/').next().unwrap_or("");
        if hash.len() != 128 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid Berry checksum".into());
        }
        for key in keys.split(", ") {
            let (name, range) = descriptor(key, true)?;
            if !npm::range(range).unwrap().satisfies(&parsed)
                || row.get("resolution").and_then(Value::as_str)
                    != Some(format!("{name}@npm:{ver}").as_str())
            {
                return Err("Berry resolution is not a matching npm locator".into());
            }
            put(&mut records, key.into(), Some(ver.into()), row.clone())?;
        }
    }
    if !root_seen {
        return Err("Expected a single verified Berry root workspace record".into());
    }
    Ok(records)
}
fn bun_records(raw: &str, manifest: &Value) -> Result<Records> {
    let v = unique_json(&jsonc(raw)?)?;
    let obj = v.as_object().ok_or("Invalid Bun lock")?;
    if obj.keys().any(|k| {
        !["lockfileVersion", "configVersion", "workspaces", "packages"].contains(&k.as_str())
    }) {
        return Err("Unsupported Bun lock metadata".into());
    }
    let lock_version = v.get("lockfileVersion").and_then(Value::as_u64);
    if !matches!(lock_version, Some(1))
        && !(lock_version == Some(2) && v.get("configVersion").and_then(Value::as_u64) == Some(1))
    {
        return Err("Unsupported Bun generation/config".into());
    }
    let workspaces = v
        .get("workspaces")
        .and_then(Value::as_object)
        .ok_or("Missing Bun workspaces")?;
    if workspaces.len() != 1 {
        return Err("Unsupported Bun workspaces".into());
    }
    let root = workspaces
        .get("")
        .and_then(Value::as_object)
        .ok_or("Invalid Bun root")?;
    if root.keys().any(|k| {
        ![
            "name",
            "version",
            "dependencies",
            "devDependencies",
            "optionalDependencies",
        ]
        .contains(&k.as_str())
    }) {
        return Err("Unsupported Bun root workspace metadata".into());
    }
    for cat in npm::WRITABLE {
        if root.get(cat) != manifest.get(cat) {
            return Err("Bun root declarations do not match manifest".into());
        }
    }
    let mut records = Records::new();
    for key in ["lockfileVersion", "configVersion", "workspaces"] {
        if let Some(meta) = v.get(key) {
            put(&mut records, format!("__{key}"), None, meta.clone())?;
        }
    }
    for (key, row) in v
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("Missing Bun package map")?
    {
        let a = row
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("Unsupported Bun package tuple")?;
        let locator = a[0].as_str().ok_or("Invalid Bun locator")?;
        let (name, ver) = locator.rsplit_once('@').ok_or("Unsupported Bun locator")?;
        if !npm::package_name(name) || npm::stable(ver).is_none() {
            return Err("Unsupported Bun locator".into());
        }
        // Nested keys use literal slash-separated package name chains. Treat
        // scoped names as two segments, reject aliases and invalid path components.
        let mut parts = key.split('/');
        let mut last = String::new();
        while let Some(part) = parts.next() {
            last = if part.starts_with('@') {
                format!("{}/{}", part, parts.next().ok_or("Invalid scoped Bun key")?)
            } else {
                part.to_owned()
            };
            if !npm::package_name(&last) {
                return Err("Invalid Bun package key".into());
            }
        }
        if last != name {
            return Err("Bun alias or ambiguous package key".into());
        }
        let source = a[1].as_str().ok_or("Invalid Bun source")?;
        let integrity = a[3]
            .as_str()
            .filter(|s| npm::strong_integrity(s))
            .ok_or("Missing strong Bun integrity")?;
        if !source.is_empty()
            && public_url(name, ver, Some(source), Some(integrity), false) != "public_npm"
        {
            return Err("Bun package source is not public npm".into());
        }
        let metadata = a[2].as_object().ok_or("Invalid Bun metadata")?;
        if metadata.keys().any(|k| {
            ![
                "dependencies",
                "optionalDependencies",
                "peerDependencies",
                "optionalPeers",
                "bin",
                "os",
                "cpu",
                "libc",
            ]
            .contains(&k.as_str())
        }) {
            return Err("Unsupported Bun package metadata".into());
        }
        for cat in ["dependencies", "optionalDependencies", "peerDependencies"] {
            if let Some(deps) = metadata.get(cat) {
                safe_ranges(deps)?;
            }
        }
        put(&mut records, key.clone(), Some(ver.into()), row.clone())?;
    }
    Ok(records)
}
fn parse_pair(
    manifest_bytes: &[u8],
    lock_bytes: &[u8],
    manager: Manager,
) -> Result<(Value, Lock, Records)> {
    let (m, major) = manifest(manifest_bytes, manager)?;
    let raw = checked(lock_bytes)?;
    let (lock, records) = match manager {
        Manager::Yarn if major == 1 => (Lock::yarn(lock_bytes)?, classic_records(raw)?),
        Manager::Yarn => (Lock::yarn(lock_bytes)?, berry_records(raw, &m, major)?),
        Manager::Bun => (Lock::bun(lock_bytes)?, bun_records(raw, &m)?),
    };
    let expected = match (manager, major) {
        (Manager::Yarn, 1) => "yarn-classic-v1",
        (Manager::Yarn, _) => "yarn-berry",
        (Manager::Bun, _) => lock.kind,
    };
    if lock.kind != expected {
        return Err("Lock generation and pinned manager differ".into());
    }
    for cat in npm::WRITABLE {
        if let Some(deps) = m.get(cat).and_then(Value::as_object) {
            for (name, declared) in deps {
                direct(&lock, cat, name, declared)?;
            }
        }
    }
    Ok((m, lock, records))
}
fn direct(lock: &Lock, category: &str, name: &str, declared: &Value) -> Result<String> {
    let entry = lock
        .direct(category, name, declared)
        .ok_or("Unresolved direct package")?;
    if !["public_npm", "implicit_yarn", "implicit_bun"].contains(&entry.evidence) {
        return Err("Ambiguous direct package provenance".into());
    }
    Ok(entry.version)
}
fn selected_manifest(before: &Value, lock: &Lock, selections: &[Change]) -> Result<Value> {
    if selections.is_empty() {
        return Err("No approved changes".into());
    }
    let mut next = before.clone();
    let mut seen = BTreeSet::new();
    for s in selections {
        if !npm::WRITABLE.contains(&s.category.as_str())
            || !npm::package_name(&s.name)
            || !seen.insert((&s.category, &s.name))
        {
            return Err("Invalid or duplicate selected package".into());
        }
        let old = before
            .get(&s.category)
            .and_then(|m| m.get(&s.name))
            .ok_or("Selected dependency absent")?;
        if old.as_str() != Some(s.declared.as_str())
            || direct(lock, &s.category, &s.name, old)? != s.from
        {
            return Err("Selected declaration or locked version differs".into());
        }
        if npm::stable(&s.target).ok_or("Invalid selected target")?
            <= npm::stable(&s.from).ok_or("Invalid previous version")?
        {
            return Err("Selected target must be a stable forward update".into());
        }
        *next
            .get_mut(&s.category)
            .and_then(|m| m.get_mut(&s.name))
            .ok_or("Missing selected manifest declaration")? = Value::String(s.target.clone());
    }
    Ok(next)
}
pub fn prepare_manifest(
    manifest: &[u8],
    lock: &[u8],
    selections: &[Change],
    manager: Manager,
) -> Result<Vec<u8>> {
    let (before, lock, _) = parse_pair(manifest, lock, manager)?;
    let next = selected_manifest(&before, &lock, selections)?;
    let mut bytes = serde_json::to_vec_pretty(&next)?;
    bytes.push(b'\n');
    Ok(bytes)
}
/// Strictly verify the original lock/source/graph before deriving a resolver
/// manifest. No public proof may be inferred from lockfile integrity alone.
pub fn prepare_verified_manifest(
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
    manager: Manager,
    proofs: &PublicProofs,
) -> Result<Vec<u8>> {
    let (m, l, records) = parse_pair(manifest, lock, manager)?;
    verify_sources(manager, &m, &l, &records, proofs)?;
    let mut bytes = serde_json::to_vec_pretty(&selected_manifest(&m, &l, changes)?)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn verify_structure_pair(
    before_manifest: &[u8],
    before_lock: &[u8],
    after_manifest: &[u8],
    after_lock: &[u8],
    selections: &[Change],
    manager: Manager,
) -> Result<Vec<LockDelta>> {
    let (before, old, old_records) = parse_pair(before_manifest, before_lock, manager)?;
    let (after, new, new_records) = parse_pair(after_manifest, after_lock, manager)?;
    if old.kind != new.kind
        || ["__metadata", "__lockfileVersion", "__configVersion"]
            .iter()
            .any(|k| old_records.get(*k) != new_records.get(*k))
        || after != selected_manifest(&before, &old, selections)?
    {
        return Err("Unexpected manifest or lock generation changes".into());
    }
    for cat in npm::WRITABLE {
        if let Some(deps) = before.get(cat).and_then(Value::as_object) {
            for (name, declared) in deps {
                let selected = selections
                    .iter()
                    .find(|s| s.category == cat && s.name == *name);
                let previous = direct(&old, cat, name, declared)?;
                let expected = selected.map_or(previous.as_str(), |s| s.target.as_str());
                if direct(&new, cat, name, &after[cat][name])? != expected {
                    return Err(
                        "Selected target mismatch or unselected direct resolution drift".into(),
                    );
                }
            }
        }
    }
    let keys = old_records
        .keys()
        .chain(new_records.keys())
        .collect::<BTreeSet<_>>();
    let mut delta = Vec::new();
    for key in keys {
        let a = old_records.get(key);
        let b = new_records.get(key);
        if a != b {
            delta.push(LockDelta {
                path: key.clone(),
                before: a.and_then(|x| x.0.clone()),
                after: b.and_then(|x| x.0.clone()),
                metadata_changed: a.map(|x| &x.1) != b.map(|x| &x.1),
            });
        }
    }
    Ok(delta)
}

/// Caller-supplied, independently verified exact public npm dist metadata.
/// This adapter does not fetch or authenticate proof. Never construct proof
/// merely from the lockfile. Version and package name form the lookup key.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicProof {
    pub tarball: String,
    pub integrity: String,
    pub shasum: Option<String>,
    /// Authenticated exact-version package manifest dependencies, not lock data.
    pub dependencies: BTreeMap<String, String>,
    /// Must be derived from that same verified package manifest. Any optional,
    /// peer, bundled, alias/workspace or other unsupported resolution metadata
    /// obliges the caller to set this true; no graph proof can be fabricated.
    pub unsupported_resolution_features: bool,
}
pub type PublicProofs = BTreeMap<(String, String), PublicProof>;
impl PublicProof {
    /// Identity and exact dependency metadata must come from independently
    /// authenticated fixed-registry response, not a local lock or arbitrary URL.
    pub fn from_exact_metadata(name: &str, version: &str, value: &Value) -> Result<Self> {
        if value.get("name").and_then(Value::as_str) != Some(name)
            || value.get("version").and_then(Value::as_str) != Some(version)
        {
            return Err("Registry proof identity mismatch".into());
        }
        let dist = value.get("dist").ok_or("Missing exact dist metadata")?;
        let tarball = dist
            .get("tarball")
            .and_then(Value::as_str)
            .ok_or("Missing public tarball")?;
        let integrity = dist
            .get("integrity")
            .and_then(Value::as_str)
            .ok_or("Missing public integrity")?;
        if public_url(name, version, Some(tarball), Some(integrity), false) != "public_npm" {
            return Err("Unverified public dist metadata".into());
        }
        let shasum = dist
            .get("shasum")
            .map(|v| {
                v.as_str()
                    .filter(|s| {
                        s.len() == 40
                            && s.bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    })
                    .map(str::to_owned)
                    .ok_or("Malformed public SHA1 metadata")
            })
            .transpose()?;
        let dependencies = value
            .get("dependencies")
            .map(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()))
            .transpose()?
            .unwrap_or_default();
        let unsupported_resolution_features = [
            "optionalDependencies",
            "peerDependencies",
            "peerDependenciesMeta",
            "bundleDependencies",
            "bundledDependencies",
            "os",
            "cpu",
            "libc",
        ]
        .iter()
        .any(|k| {
            value.get(*k).is_some_and(|v| match v {
                Value::Object(m) => !m.is_empty(),
                Value::Array(a) => !a.is_empty(),
                Value::Bool(false) | Value::Null => false,
                _ => true,
            })
        }) || dependencies
            .iter()
            .any(|(n, s)| !npm::package_name(n) || npm::range(s).is_none())
            || value.get("scripts").is_some_and(|s| {
                ["preinstall", "install", "postinstall", "prepare"]
                    .iter()
                    .any(|k| s.get(k).is_some())
            });
        Ok(Self {
            tarball: tarball.into(),
            integrity: integrity.into(),
            shasum,
            dependencies,
            unsupported_resolution_features,
        })
    }
}

fn verify_sources(
    manager: Manager,
    manifest: &Value,
    lock: &Lock,
    records: &Records,
    proofs: &PublicProofs,
) -> Result<()> {
    if lock.kind == "yarn-berry" {
        // Yarn's cache/archive checksum is not npm tarball SRI. A matching
        // package manager configuration and exact metadata are insufficient.
        return Err("Yarn Berry cache checksum cannot bind the verified npm dist integrity; upgrade disabled".into());
    }
    if manifest
        .get("optionalDependencies")
        .and_then(Value::as_object)
        .is_some_and(|v| !v.is_empty())
    {
        return Err("Optional direct dependencies are outside the strict graph contract".into());
    }
    // Graph entries carry *exact* locked descriptor keys, never a best-match
    // guess. For Bun only one flat, unaliased name is supported; any nested
    // occurrence would require a separately verified resolution algorithm.
    if proofs.len() > super::MAX_ENTRIES || records.len() > super::MAX_ENTRIES {
        return Err("Verified graph entry safety limit exceeded".into());
    }
    let mut graph = BTreeMap::<String, Vec<String>>::new();
    let mut edge_count = 0usize;
    for (key, (version, value)) in records {
        let Some(version) = version else {
            continue;
        };
        let (name, integrity) = match manager {
            Manager::Yarn => (
                descriptor(key, false)?.0,
                value.get("integrity").and_then(Value::as_str),
            ),
            Manager::Bun => (
                value[0]
                    .as_str()
                    .and_then(|s| s.rsplit_once('@'))
                    .ok_or("Invalid Bun locator")?
                    .0,
                value[3].as_str(),
            ),
        };
        let proof = proofs
            .get(&(name.to_owned(), version.clone()))
            .ok_or("Missing independently verified public registry proof")?;
        if proof.unsupported_resolution_features {
            return Err(
                "Unsupported peer, optional, bundled or ambiguous proof dependency graph".into(),
            );
        }
        if manager == Manager::Yarn {
            let resolved = value
                .get("resolved")
                .and_then(Value::as_str)
                .ok_or("Missing Classic tarball")?;
            let url = url::Url::parse(resolved)?;
            if let Some(fragment) = url.fragment()
                && (proof.shasum.as_deref() != Some(fragment)
                    || fragment.len() != 40
                    || !fragment
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
            {
                return Err(
                    "Yarn Classic locked SHA1 fragment differs from authenticated registry shasum"
                        .into(),
                );
            }
        }
        let dependency_meta = match manager {
            Manager::Yarn => value,
            Manager::Bun => {
                if key.as_str() != name {
                    return Err(
                        "Bun nested package resolution is outside the flat strict graph contract"
                            .into(),
                    );
                }
                &value[2]
            }
        };
        for k in ["optionalDependencies", "peerDependencies", "optionalPeers"] {
            if dependency_meta.get(k).is_some_and(|v| match v {
                Value::Object(m) => !m.is_empty(),
                Value::Array(a) => !a.is_empty(),
                _ => true,
            }) {
                return Err("Unsupported optional or peer lock dependency graph".into());
            }
        }
        let declared = dependency_meta
            .get("dependencies")
            .map(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()))
            .transpose()?
            .unwrap_or_default();
        if declared != proof.dependencies {
            return Err(
                "Verified public package dependency graph does not match lock metadata".into(),
            );
        }
        edge_count = edge_count
            .checked_add(declared.len())
            .ok_or("Verified dependency graph limit exceeded")?;
        if edge_count > 4 * super::MAX_ENTRIES {
            return Err("Verified dependency graph edge safety limit exceeded".into());
        }
        let mut edges = Vec::new();
        for (dependency, range) in &declared {
            if !npm::package_name(dependency) || npm::range(range).is_none() {
                return Err("Unsupported proof dependency declaration".into());
            }
            edges.push(exact_edge(manager, records, dependency, range)?);
        }
        graph.insert(key.clone(), edges);
        if public_url(
            name,
            version,
            Some(&proof.tarball),
            Some(&proof.integrity),
            false,
        ) != "public_npm"
            || integrity != Some(proof.integrity.as_str())
        {
            return Err("Public registry proof does not bind locked source and integrity".into());
        }
    }
    let mut pending = Vec::new();
    for cat in ["dependencies", "devDependencies"] {
        if let Some(deps) = manifest.get(cat).and_then(Value::as_object) {
            for (name, range) in deps {
                pending.push(exact_edge(
                    manager,
                    records,
                    name,
                    range.as_str().ok_or("Unsupported root dependency range")?,
                )?);
            }
        }
    }
    let mut visited = BTreeSet::new();
    while let Some(key) = pending.pop() {
        if visited.insert(key.clone()) {
            pending.extend(
                graph
                    .get(&key)
                    .ok_or("Missing exact verified dependency graph entry")?
                    .iter()
                    .cloned(),
            );
        }
    }
    if visited.len() != graph.len() {
        return Err("Unreachable package lock record or unused descriptor".into());
    }
    Ok(())
}
fn exact_edge(manager: Manager, records: &Records, name: &str, range: &str) -> Result<String> {
    let key = match manager {
        Manager::Yarn => format!("{name}@{range}"),
        Manager::Bun => name.to_owned(),
    };
    let version = records
        .get(&key)
        .and_then(|v| v.0.as_deref())
        .and_then(npm::stable)
        .ok_or("Missing exact locked dependency reference")?;
    if !npm::range(range)
        .ok_or("Unsupported reference range")?
        .satisfies(&version)
    {
        return Err("Locked dependency does not satisfy verified declaration".into());
    }
    Ok(key)
}
/// Exact independently downloaded archive pair; a caller must authenticate
/// release metadata and obtain the actual runtime cache bytes itself. Never
/// populate this from user-supplied proof JSON or an untrusted lock alone.
pub struct BerryArchive<'a> {
    pub tarball: &'a [u8],
    pub cache_zip: &'a [u8],
}
pub type BerryArchives<'a> = BTreeMap<(String, String), BerryArchive<'a>>;

fn berry_root_scope(
    manifest: &Value,
    lock: &Lock,
    records: &Records,
) -> Result<BTreeSet<(String, String)>> {
    if lock.kind != "yarn-berry"
        || manifest.get("packageManager").and_then(Value::as_str) != Some("yarn@4.19.0")
        || records.get("__metadata").map(|x| &x.1) != Some(&json!({"version":10,"cacheKey":"10c0"}))
        || manifest
            .get("optionalDependencies")
            .and_then(Value::as_object)
            .is_some_and(|o| !o.is_empty())
    {
        return Err("Exact qualified Berry 4.19 generation 10 direct-only root required".into());
    }
    let mut wanted = BTreeSet::new();
    let mut names = BTreeSet::new();
    for cat in ["dependencies", "devDependencies"] {
        if let Some(deps) = manifest.get(cat).and_then(Value::as_object) {
            for (name, spec) in deps {
                let version = spec
                    .as_str()
                    .ok_or("Exact stable dependency pin required")?;
                if !npm::stable(version).is_some_and(|v| v.to_string() == version)
                    || !names.insert(name.clone())
                    || direct(lock, cat, name, spec)? != version
                {
                    return Err("Exact unique direct Berry stable pin required".into());
                }
                wanted.insert((name.clone(), version.to_owned()));
            }
        }
    }
    if wanted.is_empty() || wanted.len() > 20 {
        return Err("Berry direct archive count limit".into());
    }
    let mut actual = BTreeSet::new();
    for (key, (v, value)) in records {
        let Some(version) = v else {
            if key != "__metadata"
                && (value.get("version").and_then(Value::as_str) != Some("0.0.0-use.local")
                    || value.get("languageName").and_then(Value::as_str) != Some("unknown")
                    || value
                        .as_object()
                        .ok_or("Invalid root record")?
                        .keys()
                        .any(|k| {
                            ![
                                "version",
                                "resolution",
                                "dependencies",
                                "languageName",
                                "linkType",
                            ]
                            .contains(&k.as_str())
                        }))
            {
                return Err("Unsupported Berry root workspace record".into());
            }
            continue;
        };
        let (name, range) = descriptor(key, true)?;
        if range != version
            || !actual.insert((name.to_owned(), version.clone()))
            || !wanted.contains(&(name.to_owned(), version.clone()))
            || value.get("languageName").and_then(Value::as_str) != Some("node")
            || value
                .as_object()
                .ok_or("Invalid Berry package")?
                .keys()
                .any(|k| {
                    ![
                        "version",
                        "resolution",
                        "checksum",
                        "languageName",
                        "linkType",
                    ]
                    .contains(&k.as_str())
                })
        {
            return Err(
                "Unsupported unapproved Berry transitive, aliased or conditional lock entry".into(),
            );
        }
        let checksum = value
            .get("checksum")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix("10c0/"))
            .ok_or("Exact Berry cache checksum required")?;
        if checksum.len() != 128
            || !checksum
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("Invalid exact Berry cache checksum".into());
        }
    }
    if actual != wanted {
        return Err("Berry lock does not close over exactly approved direct packages".into());
    }
    Ok(actual)
}
fn verify_berry_root(
    manifest: &Value,
    lock: &Lock,
    records: &Records,
    proofs: &PublicProofs,
    archives: &BerryArchives<'_>,
) -> Result<BTreeSet<(String, String)>> {
    let actual = berry_root_scope(manifest, lock, records)?;
    for (key, (version, value)) in records {
        let Some(version) = version else {
            continue;
        };
        let (name, _) = descriptor(key, true)?;
        let k = (name.to_owned(), version.clone());
        let proof = proofs
            .get(&k)
            .ok_or("Missing independently authenticated exact npm metadata")?;
        if proof.unsupported_resolution_features
            || !proof.dependencies.is_empty()
            || public_url(
                name,
                version,
                Some(&proof.tarball),
                Some(&proof.integrity),
                false,
            ) != "public_npm"
        {
            return Err("Unsupported Berry public source/graph".into());
        }
        let bytes = archives
            .get(&k)
            .ok_or("Missing exact independently verified archive/cache")?;
        let checksum = value
            .get("checksum")
            .and_then(Value::as_str)
            .ok_or("Berry cache checksum missing")?;
        crate::archive_proof::verify_berry_package(
            name,
            version,
            &proof.integrity,
            checksum,
            bytes.tarball,
            bytes.cache_zip,
        )?;
    }
    Ok(actual)
}
/// Source scope for a direct native resolver. This validates the same exact
/// root/lock structure as archive verification before any registry or process
/// invocation, without pretending that structural evidence authenticates bytes.
type BerryResolverKeys = BTreeSet<(String, String)>;
type BerryResolverScope = (BerryResolverKeys, BerryResolverKeys);
pub(crate) fn berry_resolver_scope(
    m: &[u8],
    l: &[u8],
    changes: &[Change],
) -> Result<BerryResolverScope> {
    let (manifest, lock, records) = parse_pair(m, l, Manager::Yarn)?;
    let before = berry_root_scope(&manifest, &lock, &records)?;
    if manifest.get("dependenciesMeta").is_some() {
        return Err("Berry dependency configuration is unsupported".into());
    }
    if before.iter().any(|(name, _)| name.starts_with('@')) {
        return Err("Scoped Berry package cache names remain unsupported".into());
    }
    let selected = selected_manifest(&manifest, &lock, changes)?;
    let mut after = BTreeSet::new();
    for cat in ["dependencies", "devDependencies"] {
        if let Some(deps) = selected.get(cat).and_then(Value::as_object) {
            for (name, declared) in deps {
                let version = declared.as_str().ok_or("Exact Berry target required")?;
                if name.starts_with('@')
                    || !npm::package_name(name)
                    || !npm::stable(version).is_some_and(|v| v.to_string() == version)
                    || !after.insert((name.clone(), version.to_owned()))
                {
                    return Err("Exact unscoped stable Berry target required".into());
                }
            }
        }
    }
    if after.len() != before.len() {
        return Err("Berry selected direct set changed".into());
    }
    Ok((before, after))
}
pub(crate) fn verify_berry_archive_root(
    m: &[u8],
    l: &[u8],
    proofs: &PublicProofs,
    archives: &BerryArchives<'_>,
) -> Result<BTreeSet<(String, String)>> {
    let (manifest, lock, records) = parse_pair(m, l, Manager::Yarn)?;
    verify_berry_root(&manifest, &lock, &records, proofs, archives)
}
pub(crate) fn prepare_berry_archive_manifest(
    m: &[u8],
    l: &[u8],
    changes: &[Change],
    proofs: &PublicProofs,
    archives: &BerryArchives<'_>,
) -> Result<Vec<u8>> {
    let (manifest, lock, records) = parse_pair(m, l, Manager::Yarn)?;
    verify_berry_root(&manifest, &lock, &records, proofs, archives)?;
    let mut bytes = serde_json::to_vec_pretty(&selected_manifest(&manifest, &lock, changes)?)?;
    bytes.push(b'\n');
    Ok(bytes)
}
/// Verify a narrow actual Berry v4.19 direct exact-pin pair against authenticated
/// metadata and raw archive/cache bytes. Remains an offline proof primitive,
/// not a native runner, signed validation, or approval/activation path.
pub fn verify_berry_archive_pair(
    before: (&[u8], &[u8]),
    after: (&[u8], &[u8]),
    selections: &[Change],
    proofs: &PublicProofs,
    archives: &BerryArchives<'_>,
) -> Result<Vec<LockDelta>> {
    if proofs.len() > 40 || archives.len() > 40 {
        return Err("Berry archive proof count limit".into());
    }
    let total = archives
        .values()
        .try_fold(0usize, |n, a| {
            n.checked_add(a.tarball.len())?
                .checked_add(a.cache_zip.len())
        })
        .ok_or("Archive proof bytes overflow")?;
    if total > 32 * 1024 * 1024 {
        return Err("Aggregate Berry archive proof size limit".into());
    }
    let (am, a, ar) = parse_pair(before.0, before.1, Manager::Yarn)?;
    let (bm, b, br) = parse_pair(after.0, after.1, Manager::Yarn)?;
    let mut exact = verify_berry_root(&am, &a, &ar, proofs, archives)?;
    exact.extend(verify_berry_root(&bm, &b, &br, proofs, archives)?);
    if proofs.keys().cloned().collect::<BTreeSet<_>>() != exact
        || archives.keys().cloned().collect::<BTreeSet<_>>() != exact
    {
        return Err("Unexpected/unapproved additional archive proof".into());
    }
    verify_structure_pair(
        before.0,
        before.1,
        after.0,
        after.1,
        selections,
        Manager::Yarn,
    )
}

/// Strict proof-bound pair verifier; never invokes a package manager. The
/// legacy metadata-only Berry path remains blocked; archive-bound comparison
/// must use the distinct explicit verification contract above.
/// The caller must separately validate the real source configuration,
/// precisely pin and sandbox the executable, and obtain network/registry consent.
pub fn verify_pair(
    before_manifest: &[u8],
    before_lock: &[u8],
    after_manifest: &[u8],
    after_lock: &[u8],
    selections: &[Change],
    manager: Manager,
    proofs: &PublicProofs,
) -> Result<Vec<LockDelta>> {
    let (am, a, ar) = parse_pair(before_manifest, before_lock, manager)?;
    let (bm, b, br) = parse_pair(after_manifest, after_lock, manager)?;
    verify_sources(manager, &am, &a, &ar, proofs)?;
    verify_sources(manager, &bm, &b, &br, proofs)?;
    verify_structure_pair(
        before_manifest,
        before_lock,
        after_manifest,
        after_lock,
        selections,
        manager,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    const SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    pub(crate) fn manifest(pin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"name":"fixture-app","packageManager":pin,"dependencies":{"selected":"^1.0.0","unchanged":"^2.0.0"}})).unwrap()
    }
    pub(crate) fn changes() -> Vec<Change> {
        vec![Change {
            id: "dependencies:selected".into(),
            category: "dependencies".into(),
            name: "selected".into(),
            from: "1.0.0".into(),
            declared: "^1.0.0".into(),
            target: "1.1.0".into(),
            update_type: "minor".into(),
        }]
    }
    pub(crate) fn classic(selected: &str, range: &str, other: &str, remote: &str) -> Vec<u8> {
        format!("# yarn lockfile v1\nselected@{range}:\n  version \"{selected}\"\n  resolved \"https://{remote}/selected/-/selected-{selected}.tgz\"\n  integrity {SRI}\nunchanged@^2.0.0:\n  version \"{other}\"\n  resolved \"https://registry.npmjs.org/unchanged/-/unchanged-{other}.tgz\"\n  integrity {SRI}\n").into_bytes()
    }
    fn berry(selected: &str, range: &str) -> Vec<u8> {
        format!("__metadata:\n  version: 8\n  cacheKey: 10c0\n\"fixture-app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"fixture-app@workspace:.\"\n  dependencies:\n    selected: \"npm:{range}\"\n    unchanged: \"npm:^2.0.0\"\n  linkType: soft\n\"selected@npm:{range}\":\n  version: {selected}\n  resolution: \"selected@npm:{selected}\"\n  checksum: 10c0/{}\n  linkType: hard\n\"unchanged@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"unchanged@npm:2.0.0\"\n  checksum: 10c0/{}\n  linkType: hard\n","a".repeat(128),"b".repeat(128)).into_bytes()
    }
    pub(crate) fn bun(selected: &str, range: &str, other: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"lockfileVersion":1,"workspaces":{"":{"name":"fixture-app","dependencies":{"selected":range,"unchanged":"^2.0.0"}}},"packages":{"selected":[format!("selected@{selected}"),"",{},SRI],"unchanged":[format!("unchanged@{other}"),"",{},SRI]}})).unwrap()
    }
    pub(crate) fn proofs() -> PublicProofs {
        [
            ("selected", "1.0.0"),
            ("selected", "1.1.0"),
            ("unchanged", "2.0.0"),
        ]
        .into_iter()
        .map(|(n, v)| {
            (
                (n.into(), v.into()),
                PublicProof {
                    tarball: format!("https://registry.npmjs.org/{n}/-/{n}-{v}.tgz"),
                    integrity: SRI.into(),
                    shasum: None,
                    dependencies: BTreeMap::new(),
                    unsupported_resolution_features: false,
                },
            )
        })
        .collect()
    }

    #[test]
    fn berry_direct_scope_checked_before_runtime_and_network() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/runtime-node-2026-12-24/yarn-berry");
        let m = std::fs::read(fixture.join("before-manifest.json")).unwrap();
        let l = std::fs::read(fixture.join("before-yarn.lock")).unwrap();
        let c = Change {
            id: "dependencies:is-number".into(),
            category: "dependencies".into(),
            name: "is-number".into(),
            from: "6.0.0".into(),
            declared: "6.0.0".into(),
            target: "7.0.0".into(),
            update_type: "major".into(),
        };
        let (before, after) = berry_resolver_scope(&m, &l, std::slice::from_ref(&c)).unwrap();
        assert_eq!(
            before,
            [
                ("is-number".into(), "6.0.0".into()),
                ("escape-string-regexp".into(), "4.0.0".into())
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            after,
            [
                ("is-number".into(), "7.0.0".into()),
                ("escape-string-regexp".into(), "4.0.0".into())
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        let mut wrong = c.clone();
        wrong.target = "6.0.0".into();
        assert!(berry_resolver_scope(&m, &l, &[wrong]).is_err());
        let mstr = String::from_utf8(m.clone()).unwrap();
        let lstr = String::from_utf8(l.clone()).unwrap();
        let scoped = mstr.replace("is-number", "@fixture/is-number");
        let scoped_l = lstr.replace("is-number", "@fixture/is-number");
        let mut sc = c.clone();
        sc.name = "@fixture/is-number".into();
        sc.id = "dependencies:@fixture/is-number".into();
        assert!(berry_resolver_scope(scoped.as_bytes(), scoped_l.as_bytes(), &[sc]).is_err());
        let range = mstr.replace("\"6.0.0\"", "\"^6.0.0\"");
        assert!(berry_resolver_scope(range.as_bytes(), &l, std::slice::from_ref(&c)).is_err());
        let extra = lstr.replace(
            "  languageName: node",
            "  dependencies:\n    is-number: \"npm:6.0.0\"\n  languageName: node",
        );
        assert!(berry_resolver_scope(&m, extra.as_bytes(), std::slice::from_ref(&c)).is_err());
        let checksum = lstr.replace("checksum: 10c0/", "checksum: 99c9/");
        assert!(berry_resolver_scope(&m, checksum.as_bytes(), std::slice::from_ref(&c)).is_err());
        let mut workspace: Value = serde_json::from_slice(&m).unwrap();
        workspace["workspaces"] = json!(["packages/*"]);
        assert!(
            berry_resolver_scope(
                &serde_json::to_vec(&workspace).unwrap(),
                &l,
                std::slice::from_ref(&c)
            )
            .is_err()
        );
    }
    #[test]
    fn classic_verification_and_complete_delta() {
        let m = manifest("yarn@1.22.22");
        let a = classic("1.0.0", "^1.0.0", "2.0.0", "registry.npmjs.org");
        let b = classic("1.1.0", "1.1.0", "2.0.0", "registry.npmjs.org");
        let x = prepare_manifest(&m, &a, &changes(), Manager::Yarn).unwrap();
        let d = verify_pair(&m, &a, &x, &b, &changes(), Manager::Yarn, &proofs()).unwrap();
        assert_eq!(d.len(), 2);
        assert!(
            d.iter()
                .any(|d| d.before.as_deref() == Some("1.0.0") && d.after.is_none())
        );
        assert!(
            d.iter()
                .any(|d| d.before.is_none() && d.after.as_deref() == Some("1.1.0"))
        );
        assert!(
            verify_pair(
                &m,
                &a,
                &x,
                &b,
                &changes(),
                Manager::Yarn,
                &PublicProofs::new()
            )
            .is_err()
        );
        let drift = classic("1.1.0", "1.1.0", "2.1.0", "registry.npmjs.org");
        assert!(verify_structure_pair(&m, &a, &x, &drift, &changes(), Manager::Yarn).is_err());
        let unsafe_lock = classic("1.1.0", "1.1.0", "2.0.0", "private.invalid");
        assert!(
            verify_structure_pair(&m, &a, &x, &unsafe_lock, &changes(), Manager::Yarn).is_err()
        );
        let mut duplicate = b.clone();
        duplicate.extend_from_slice(&b);
        assert!(verify_structure_pair(&m, &a, &x, &duplicate, &changes(), Manager::Yarn).is_err());
        let mut changed: Value = serde_json::from_slice(&x).unwrap();
        changed["scripts"] = json!({"postinstall":"bad"});
        assert!(
            verify_structure_pair(
                &m,
                &a,
                &serde_json::to_vec(&changed).unwrap(),
                &b,
                &changes(),
                Manager::Yarn
            )
            .is_err()
        );
    }
    #[test]
    fn bun_requires_exact_integrity_proof_and_rejects_drift() {
        let m = manifest("bun@1.3.1");
        let a = bun("1.0.0", "^1.0.0", "2.0.0");
        let b = bun("1.1.0", "1.1.0", "2.0.0");
        let x = prepare_manifest(&m, &a, &changes(), Manager::Bun).unwrap();
        let d = verify_pair(&m, &a, &x, &b, &changes(), Manager::Bun, &proofs()).unwrap();
        assert_eq!(d.len(), 2);
        assert!(
            d.iter()
                .any(|d| d.path == "__workspaces" && d.metadata_changed)
        );
        assert!(
            d.iter()
                .any(|d| d.path == "selected" && d.after.as_deref() == Some("1.1.0"))
        );
        let mut bad = proofs();
        bad.get_mut(&("selected".into(), "1.1.0".into()))
            .unwrap()
            .integrity = SRI.replace('A', "B");
        assert!(verify_pair(&m, &a, &x, &b, &changes(), Manager::Bun, &bad).is_err());
        assert!(
            verify_structure_pair(
                &m,
                &a,
                &x,
                &bun("1.1.0", "1.1.0", "2.1.0"),
                &changes(),
                Manager::Bun
            )
            .is_err()
        );
        let duplicate = String::from_utf8(b.clone()).unwrap().replace(
            "\"lockfileVersion\":1",
            "\"lockfileVersion\":1,\"lockfileVersion\":1",
        );
        assert!(
            verify_structure_pair(&m, &a, &x, duplicate.as_bytes(), &changes(), Manager::Bun)
                .is_err()
        );
    }
    #[test]
    fn berry_structural_fixture_but_strict_source_proof_blocked() {
        let m = manifest("yarn@4.5.3");
        let a = berry("1.0.0", "^1.0.0");
        let b = berry("1.1.0", "1.1.0");
        let x = prepare_manifest(&m, &a, &changes(), Manager::Yarn).unwrap();
        let delta = verify_structure_pair(&m, &a, &x, &b, &changes(), Manager::Yarn).unwrap();
        assert_eq!(delta.len(), 3);
        assert!(verify_pair(&m, &a, &x, &b, &changes(), Manager::Yarn, &proofs()).is_err());
        let wrong_generation = String::from_utf8(b)
            .unwrap()
            .replace("version: 8", "version: 6");
        assert!(
            verify_structure_pair(
                &m,
                &a,
                &x,
                wrong_generation.as_bytes(),
                &changes(),
                Manager::Yarn
            )
            .is_err()
        );
    }

    #[test]
    fn verified_graph_requires_reachable_exact_references_and_rejects_same_sri_tampering() {
        let old = classic("1.0.0", "^1.0.0", "2.0.0", "registry.npmjs.org");
        let new = classic("1.1.0", "1.1.0", "2.0.0", "registry.npmjs.org");
        let m = manifest("yarn@1.22.22");
        let x = prepare_manifest(&m, &old, &changes(), Manager::Yarn).unwrap();
        let transitive = format!(
            "helper@^3.0.0:\n  version \"3.0.0\"\n  resolved \"https://registry.npmjs.org/helper/-/helper-3.0.0.tgz\"\n  integrity {SRI}\n"
        );
        let with_graph = |bytes: Vec<u8>| {
            let raw = String::from_utf8(bytes).unwrap();
            raw.replacen(
                "unchanged@^2.0.0:",
                "  dependencies:\n    helper \"^3.0.0\"\nunchanged@^2.0.0:",
                1,
            ) + &transitive
        };
        let a = with_graph(old);
        let b = with_graph(new);
        let mut proof = proofs();
        for ver in ["1.0.0", "1.1.0"] {
            proof
                .get_mut(&("selected".into(), ver.into()))
                .unwrap()
                .dependencies
                .insert("helper".into(), "^3.0.0".into());
        }
        proof.insert(
            ("helper".into(), "3.0.0".into()),
            PublicProof {
                tarball: "https://registry.npmjs.org/helper/-/helper-3.0.0.tgz".into(),
                integrity: SRI.into(),
                shasum: None,
                dependencies: BTreeMap::new(),
                unsupported_resolution_features: false,
            },
        );
        assert!(
            verify_pair(
                &m,
                a.as_bytes(),
                &x,
                b.as_bytes(),
                &changes(),
                Manager::Yarn,
                &proof
            )
            .is_ok()
        );
        let tampered = b.replace("helper \"^3.0.0\"", "helper \"3.0.0\"");
        assert!(
            verify_pair(
                &m,
                a.as_bytes(),
                &x,
                tampered.as_bytes(),
                &changes(),
                Manager::Yarn,
                &proof
            )
            .is_err()
        );
        let missing = b.replace(transitive.as_str(), "");
        assert!(
            verify_pair(
                &m,
                a.as_bytes(),
                &x,
                missing.as_bytes(),
                &changes(),
                Manager::Yarn,
                &proof
            )
            .is_err()
        );
        let orphan = b.clone()
            + &format!(
                "unused@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/unused/-/unused-1.0.0.tgz\"\n  integrity {SRI}\n"
            );
        proof.insert(
            ("unused".into(), "1.0.0".into()),
            PublicProof {
                tarball: "https://registry.npmjs.org/unused/-/unused-1.0.0.tgz".into(),
                integrity: SRI.into(),
                shasum: None,
                dependencies: BTreeMap::new(),
                unsupported_resolution_features: false,
            },
        );
        assert!(
            verify_pair(
                &m,
                a.as_bytes(),
                &x,
                orphan.as_bytes(),
                &changes(),
                Manager::Yarn,
                &proof
            )
            .is_err()
        );
    }
    #[test]
    fn bun_flat_verified_graph_only() {
        let m = manifest("bun@1.3.1");
        let old = bun("1.0.0", "^1.0.0", "2.0.0");
        let new = bun("1.1.0", "1.1.0", "2.0.0");
        let x = prepare_manifest(&m, &old, &changes(), Manager::Bun).unwrap();
        let with_graph = |bytes: Vec<u8>| {
            let mut v: Value = serde_json::from_slice(&bytes).unwrap();
            v["packages"]["selected"][2]["dependencies"] = json!({"helper":"^3.0.0"});
            v["packages"]["helper"] = json!(["helper@3.0.0", "", {}, SRI]);
            v
        };
        let a = with_graph(old);
        let b = with_graph(new);
        let mut proof = proofs();
        for ver in ["1.0.0", "1.1.0"] {
            proof
                .get_mut(&("selected".into(), ver.into()))
                .unwrap()
                .dependencies
                .insert("helper".into(), "^3.0.0".into());
        }
        proof.insert(
            ("helper".into(), "3.0.0".into()),
            PublicProof {
                tarball: "https://registry.npmjs.org/helper/-/helper-3.0.0.tgz".into(),
                integrity: SRI.into(),
                shasum: None,
                dependencies: BTreeMap::new(),
                unsupported_resolution_features: false,
            },
        );
        let a_bytes = serde_json::to_vec(&a).unwrap();
        assert!(
            verify_pair(
                &m,
                &a_bytes,
                &x,
                &serde_json::to_vec(&b).unwrap(),
                &changes(),
                Manager::Bun,
                &proof
            )
            .is_ok()
        );
        let mut tampered = b.clone();
        tampered["packages"]["selected"][2]["dependencies"]["helper"] = json!("3.0.0");
        assert!(
            verify_pair(
                &m,
                &a_bytes,
                &x,
                &serde_json::to_vec(&tampered).unwrap(),
                &changes(),
                Manager::Bun,
                &proof
            )
            .is_err()
        );
        let mut nested = b.clone();
        let helper = nested["packages"]
            .as_object_mut()
            .unwrap()
            .remove("helper")
            .unwrap();
        nested["packages"]["selected/helper"] = helper;
        assert!(
            verify_pair(
                &m,
                &a_bytes,
                &x,
                &serde_json::to_vec(&nested).unwrap(),
                &changes(),
                Manager::Bun,
                &proof
            )
            .is_err()
        );
        proof
            .get_mut(&("helper".into(), "3.0.0".into()))
            .unwrap()
            .unsupported_resolution_features = true;
        assert!(
            verify_pair(
                &m,
                &a_bytes,
                &x,
                &serde_json::to_vec(&b).unwrap(),
                &changes(),
                Manager::Bun,
                &proof
            )
            .is_err()
        );
    }
}
