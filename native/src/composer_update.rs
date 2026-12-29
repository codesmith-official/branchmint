//! Pure, fail-closed Composer root upgrade review guards. No runtime execution or approval path.
use crate::{
    Result,
    approval::Change,
    composer::{
        self, FixtureCatalog, upgrade_constraint_matches, upgrade_platform, upgrade_public_release,
        upgrade_version,
    },
    repository::{self, Scope},
    resolution::LockDelta,
    scan::{self, Digests},
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

const SECTIONS: [&str; 2] = ["require", "require-dev"];
const LOCK_SECTIONS: [&str; 2] = ["packages", "packages-dev"];
const MAX_LOCK: usize = 1000;
const MAX_CHANGES: usize = 100;

// Reject duplicate JSON keys instead of accepting whichever value a parser sees last.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded JSON value with unique keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("Invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut values = vec![];
                while let Some(Unique(v)) = a.next_element()? {
                    values.push(v)
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut values = Map::new();
                while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                    if values.insert(k, v).is_some() {
                        return Err(de::Error::custom("Duplicate JSON key"));
                    }
                }
                Ok(Unique(Value::Object(values)))
            }
        }
        d.deserialize_any(V)
    }
}
fn object(raw: &[u8]) -> Result<Value> {
    if raw.len() > repository::LIMIT {
        return Err("Composer file exceeds safety bound".into());
    }
    let Unique(v) = serde_json::from_slice(raw)?;
    if !v.is_object() {
        return Err("Composer file is not a JSON object".into());
    }
    Ok(v)
}
fn empty(v: Option<&Value>) -> bool {
    match v {
        None => true,
        Some(Value::Object(o)) => o.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    }
}
fn map<'a>(v: &'a Value, field: &str) -> Result<Option<&'a Map<String, Value>>> {
    match v.get(field) {
        None => Ok(None),
        Some(x) => Ok(Some(
            x.as_object().ok_or("Malformed Composer requirement map")?,
        )),
    }
}
fn platform_constraint(name: &str, declared: &Value) -> bool {
    upgrade_platform(name)
        && name.len() <= 120
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && declared.as_str().is_some_and(|s| {
            !s.is_empty() && s.len() <= 160 && !s.contains(['@', ':', '/', '\\', '\n', '\r'])
        })
}
fn supported_manifest(m: &Value) -> Result<()> {
    for key in [
        "repositories",
        "config",
        "replace",
        "provide",
        "conflict",
        "extra",
        "scripts",
        "scripts-descriptions",
        "scripts-aliases",
        "bin",
    ] {
        if !empty(m.get(key)) {
            return Err("Custom Composer settings, scripts, virtual packages or executable config are outside the safe upgrade subset".into());
        }
    }
    if m.get("minimum-stability")
        .is_some_and(|v| v.as_str() != Some("stable"))
        || m.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| !matches!(t, "project" | "library"))
    {
        return Err("Unsupported Composer project type or stability".into());
    }
    // Disallow configuration/include/workspace flags unknown to the reviewed schema.
    if m.as_object()
        .ok_or("Manifest object missing")?
        .keys()
        .any(|k| {
            !matches!(
                k.as_str(),
                "name"
                    | "description"
                    | "version"
                    | "type"
                    | "keywords"
                    | "homepage"
                    | "readme"
                    | "time"
                    | "license"
                    | "authors"
                    | "support"
                    | "funding"
                    | "require"
                    | "require-dev"
                    | "minimum-stability"
                    | "prefer-stable"
                    | "autoload"
                    | "autoload-dev"
                    | "suggest"
                    | "archive"
                    | "repositories"
                    | "config"
                    | "replace"
                    | "provide"
                    | "conflict"
                    | "extra"
                    | "scripts"
                    | "scripts-descriptions"
                    | "scripts-aliases"
                    | "bin"
            )
        })
    {
        return Err("Unreviewed Composer manifest field".into());
    }
    Ok(())
}
#[derive(Clone, Copy)]
struct Entry<'a> {
    section: &'static str,
    meta: &'a Value,
    version: &'a str,
}
type Index<'a> = BTreeMap<String, Entry<'a>>;
fn same(v: Option<&Value>, w: Option<&Value>) -> bool {
    v == w || empty(v) && empty(w)
}
/// Stable releases may carry inert development branch-alias metadata. Never
/// resolve aliases: only the exact authenticated, bounded numeric alias metadata
/// used by Composer's lock writer is accepted for the selected stable release.
fn inert_branch_alias(extra: Option<&Value>, version: &str) -> bool {
    if empty(extra) {
        return true;
    }
    let Some(extra) = extra.and_then(Value::as_object) else {
        return false;
    };
    let Some(alias) = extra.get("branch-alias").and_then(Value::as_object) else {
        return false;
    };
    let Some(v) = upgrade_version(version) else {
        return false;
    };
    let expected = [
        format!("{}.x-dev", v[0]),
        format!("{}.{}.x-dev", v[0], v[1]),
        format!("{}.{}.{}.x-dev", v[0], v[1], v[2]),
    ];
    extra.len() == 1
        && !alias.is_empty()
        && alias.len() <= 2
        && alias.iter().all(|(branch, value)| {
            matches!(branch.as_str(), "dev-main" | "dev-master")
                && value
                    .as_str()
                    .is_some_and(|s| expected.iter().any(|v| v == s))
        })
}
fn verified_published_time(meta: Option<&Value>, public: Option<&Value>) -> bool {
    meta == public
        && meta.is_none_or(|v| {
            v.as_str().is_some_and(|s| {
                s.len() >= 20
                    && s.len() <= 35
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || b"T:.-+Z".contains(&b))
                    && s.parse::<jiff::Timestamp>().is_ok()
            })
        })
}
fn verified_package(name: &str, meta: &Value, proofs: &FixtureCatalog) -> Result<()> {
    let version = meta
        .get("version")
        .and_then(Value::as_str)
        .ok_or("Missing locked version")?;
    let raw = proofs
        .get(name)
        .ok_or("Every lock release requires independently authorized public metadata proof")?;
    let public = upgrade_public_release(name, version, raw)
        .ok_or("Lock release is absent from verified exact public metadata")?;
    if meta.get("source") != public.get("source") || meta.get("dist") != public.get("dist") {
        return Err("Composer source or archive disagrees with verified public release".into());
    }
    for (field, keys) in [
        ("source", &["type", "url", "reference"][..]),
        ("dist", &["type", "url", "reference", "shasum"][..]),
    ] {
        if meta
            .get(field)
            .and_then(Value::as_object)
            .is_none_or(|o| o.keys().any(|k| !keys.contains(&k.as_str())))
        {
            return Err("Unverified alternate source or archive field".into());
        }
    }
    if meta
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("library")
        != "library"
        || public
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("library")
            != "library"
    {
        return Err(
            "Composer plugins, installers and non-library packages are not eligible".into(),
        );
    }
    for key in [
        "replace",
        "provide",
        "conflict",
        "bin",
        "scripts",
        "target-dir",
        "include-path",
    ] {
        if !empty(meta.get(key)) || !empty(public.get(key)) {
            return Err(
                "Virtual, executable or special Composer dependency metadata is unsupported".into(),
            );
        }
    }
    if !same(meta.get("extra"), public.get("extra"))
        || !inert_branch_alias(meta.get("extra"), version)
        || !inert_branch_alias(public.get("extra"), version)
    {
        return Err(
            "Composer branch alias metadata is unsupported or differs from authenticated release"
                .into(),
        );
    }
    if !verified_published_time(meta.get("published-time"), public.get("published-time")) {
        return Err("Composer published-time differs from authenticated release".into());
    }
    for key in ["require", "require-dev", "autoload", "autoload-dev"] {
        if !same(meta.get(key), public.get(key)) {
            return Err(
                "Composer lock dependency or autoload metadata disagrees with public release"
                    .into(),
            );
        }
    }
    // Known descriptive and integrity fields only. Same-version metadata changes
    // are rejected later, even if they only affect descriptions.
    if meta
        .as_object()
        .ok_or("Malformed package")?
        .keys()
        .any(|k| {
            !matches!(
                k.as_str(),
                "name"
                    | "version"
                    | "source"
                    | "dist"
                    | "require"
                    | "require-dev"
                    | "suggest"
                    | "type"
                    | "autoload"
                    | "autoload-dev"
                    | "notification-url"
                    | "license"
                    | "authors"
                    | "description"
                    | "homepage"
                    | "keywords"
                    | "support"
                    | "funding"
                    | "time"
                    | "published-time"
                    | "extra"
                    | "bin"
                    | "replace"
                    | "provide"
                    | "conflict"
                    | "target-dir"
                    | "include-path"
                    | "scripts"
            )
        })
    {
        return Err("Unknown Composer lock package metadata".into());
    }
    Ok(())
}
fn index<'a>(lock: &'a Value, proofs: &FixtureCatalog) -> Result<Index<'a>> {
    let hash = lock
        .get("content-hash")
        .and_then(Value::as_str)
        .ok_or("Missing Composer content hash")?;
    if hash.len() != 32 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid Composer content hash".into());
    }
    if !empty(lock.get("aliases"))
        || !empty(lock.get("stability-flags"))
        || !empty(lock.get("platform-overrides"))
        || lock
            .get("minimum-stability")
            .is_some_and(|v| v.as_str() != Some("stable"))
    {
        return Err(
            "Unsupported Composer aliases, unstable dependencies or platform overrides".into(),
        );
    }
    let mut result = Index::new();
    for section in LOCK_SECTIONS {
        let items = lock
            .get(section)
            .and_then(Value::as_array)
            .ok_or("Missing Composer lock section")?;
        for meta in items {
            if result.len() >= MAX_LOCK {
                return Err("Composer lock package limit exceeded".into());
            }
            let name = meta
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| composer::package_name(n))
                .ok_or("Invalid locked package name")?;
            let version = meta
                .get("version")
                .and_then(Value::as_str)
                .filter(|v| upgrade_version(v).is_some())
                .ok_or("Unsupported locked release")?;
            verified_package(name, meta, proofs)?;
            if result
                .insert(
                    name.into(),
                    Entry {
                        section,
                        meta,
                        version,
                    },
                )
                .is_some()
            {
                return Err("Ambiguous duplicate Composer package".into());
            }
        }
    }
    Ok(result)
}
fn roots(manifest: &Value, lock: &Index<'_>) -> Result<BTreeMap<String, &'static str>> {
    supported_manifest(manifest)?;
    let mut direct = BTreeMap::new();
    for (i, section) in SECTIONS.into_iter().enumerate() {
        for (name, value) in map(manifest, section)?.into_iter().flatten() {
            if platform_constraint(name, value) {
                continue;
            }
            let e = lock
                .get(name)
                .ok_or("Direct Composer requirement is unresolved")?;
            if direct.len() >= MAX_LOCK
                || !composer::package_name(name)
                || e.section != LOCK_SECTIONS[i]
                || !value
                    .as_str()
                    .is_some_and(|c| upgrade_constraint_matches(c, e.version))
                || direct.insert(name.clone(), section).is_some()
            {
                return Err("Ambiguous or inconsistent direct Composer requirement".into());
            }
        }
    }
    Ok(direct)
}
fn closure(lock: &Index<'_>, roots: impl IntoIterator<Item = String>) -> Result<BTreeSet<String>> {
    let mut seen = BTreeSet::new();
    let mut queue: Vec<_> = roots.into_iter().collect();
    let mut edges = 0usize;
    while let Some(name) = queue.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let e = lock.get(&name).ok_or("Unresolved Composer closure")?;
        for (dep, constraint) in map(e.meta, "require")?.into_iter().flatten() {
            edges += 1;
            if edges > 10_000 {
                return Err("Composer dependency edge safety limit exceeded".into());
            }
            if platform_constraint(dep, constraint) {
                continue;
            }
            let d = lock
                .get(dep)
                .ok_or("Unresolved transitive Composer dependency")?;
            if !composer::package_name(dep)
                || !constraint
                    .as_str()
                    .is_some_and(|c| upgrade_constraint_matches(c, d.version))
            {
                return Err("Unsupported or inconsistent transitive Composer constraint".into());
            }
            if e.section == "packages" && d.section != "packages" {
                return Err("Runtime Composer dependency unexpectedly in dev-only lock".into());
            }
            if !seen.contains(dep) {
                queue.push(dep.clone());
            }
        }
    }
    Ok(seen)
}
fn validate_graph(manifest: &Value, lock: &Index<'_>) -> Result<BTreeMap<String, &'static str>> {
    let direct = roots(manifest, lock)?;
    if closure(lock, direct.keys().cloned())?.len() != lock.len() {
        return Err("Lock has unreachable packages; source is stale or graph unsupported".into());
    }
    Ok(direct)
}
fn expected_manifest(
    before: &Value,
    old: &Index<'_>,
    changes: &[Change],
    proofs: &FixtureCatalog,
) -> Result<Value> {
    let direct = validate_graph(before, old)?;
    if changes.is_empty() || changes.len() > MAX_CHANGES {
        return Err("Select 1 to 100 exact Composer targets".into());
    }
    let mut selected = BTreeSet::new();
    let mut next = before.clone();
    for c in changes {
        let from = old
            .get(&c.name)
            .ok_or("Selection not in locked Composer packages")?;
        let old_version = upgrade_version(&c.from).ok_or("Unsupported Composer source version")?;
        let target = upgrade_version(&c.target).ok_or("Unsupported Composer target version")?;
        if !selected.insert(&c.name)
            || !composer::package_name(&c.name)
            || direct.get(&c.name).copied() != Some(c.category.as_str())
            || from.version != c.from
            || c.id != format!("composer:.:{}:{}", c.category, c.name)
            || before
                .get(&c.category)
                .and_then(|v| v.get(&c.name))
                .and_then(Value::as_str)
                != Some(c.declared.as_str())
            || target <= old_version
        {
            return Err("Composer selection identity/source/target mismatch".into());
        }
        let expected_type = if target[0] != old_version[0] {
            "major"
        } else if target[1] != old_version[1] {
            "minor"
        } else if target[2] != old_version[2] {
            "patch"
        } else {
            "release"
        };
        if c.update_type != expected_type {
            return Err("Composer update classification mismatch".into());
        }
        let public = upgrade_public_release(
            &c.name,
            &c.target,
            proofs.get(&c.name).ok_or("Target metadata proof missing")?,
        )
        .ok_or("Approved target not a verified public stable release")?;
        if public
            .get("abandoned")
            .is_some_and(|v| v != &Value::Bool(false))
        {
            return Err("Abandoned Composer target is not eligible".into());
        }
        // Full Packagist API entries carry catalogue-only keys; project only
        // canonical lock fields consumed by the guard. Candidate lock metadata
        // itself is checked against the entire exact release in verify_pair.
        let mut projected = public.clone();
        if let Some(o) = projected.as_object_mut() {
            o.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "name"
                        | "version"
                        | "source"
                        | "dist"
                        | "type"
                        | "require"
                        | "require-dev"
                        | "autoload"
                        | "autoload-dev"
                        | "replace"
                        | "provide"
                        | "conflict"
                        | "extra"
                        | "published-time"
                        | "bin"
                        | "scripts"
                        | "target-dir"
                        | "include-path"
                )
            });
        }
        verified_package(&c.name, &projected, proofs)?;
        next.get_mut(&c.category)
            .and_then(Value::as_object_mut)
            .ok_or("Selection category missing")?
            .insert(c.name.clone(), Value::String(c.target.clone()));
    }
    Ok(next)
}
fn encoded_manifest(v: &Value, original: &[u8]) -> Result<Vec<u8>> {
    let mut s = serde_json::to_string_pretty(v)?;
    s.push('\n');
    if original.windows(2).any(|x| x == b"\r\n") {
        s = s.replace('\n', "\r\n");
    }
    Ok(s.into_bytes())
}
/// Reads only an exact clean, checked-out, tracked root pair. Nested Composer
/// or other nested project roots and unreviewed discovery are fail-closed.
pub fn committed_root(scope: &Scope, digests: &Digests) -> Result<(Vec<u8>, Vec<u8>)> {
    let current = repository::scope(&scope.repo, &scope.branch)?;
    if current.commit != scope.commit
        || current.reference != scope.reference
        || current.dirty
        || current.checked_out.as_deref() != Some(scope.branch.as_str())
    {
        return Err("Composer root requires exact clean checked-out commit".into());
    }
    let tree = repository::ManifestTree::discover(&current, false)?;
    if tree.composer_roots != ["."]
        || tree.npm_roots.iter().any(|r| r != ".")
        || !tree.nuget_projects.is_empty()
        || !tree.warnings.is_empty()
    {
        return Err(
            "Nested or ambiguous project scope cannot use root Composer upgrade guard".into(),
        );
    }
    let mut remaining = repository::MANIFEST_SCAN_BYTES;
    let manifest = tree
        .read(&current, "composer.json", false, &mut remaining)?
        .ok_or("Missing tracked composer.json")?;
    let lock = tree
        .read(&current, "composer.lock", false, &mut remaining)?
        .ok_or("Missing tracked composer.lock")?;
    if scan::hash(&manifest) != digests.manifest
        || digests.lock.as_deref() != Some(scan::hash(&lock).as_str())
    {
        return Err("Composer source digests changed; rescan/reapprove".into());
    }
    Ok((manifest, lock))
}
/// Deterministic manifest bytes, preserving every nonselected JSON value.
/// `proofs` is caller-authorized exact Packagist metadata, not arbitrary network discovery.
pub fn prepare_manifest(
    before_manifest: &[u8],
    before_lock: &[u8],
    changes: &[Change],
    proofs: &FixtureCatalog,
) -> Result<Vec<u8>> {
    let m = object(before_manifest)?;
    let l = object(before_lock)?;
    let old = index(&l, proofs)?;
    encoded_manifest(
        &expected_manifest(&m, &old, changes, proofs)?,
        before_manifest,
    )
}
fn platform_requirements(e: Option<&Entry<'_>>) -> Result<BTreeMap<String, Value>> {
    Ok(e.map(|e| map(e.meta, "require"))
        .transpose()?
        .flatten()
        .into_iter()
        .flatten()
        .filter(|(n, _)| upgrade_platform(n))
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect())
}
/// Verify exact prepared manifest, complete reviewed closure and immutable
/// unrelated requirements. No application; actual runtime validation is still required.
/// Raw official ZIP and independently generated archive from an exact Git
/// commit/tree independently authenticated by the caller. This is deliberately
/// not a self-authenticating proof; a matching ZIP comment is insufficient.
pub struct ComposerArchive<'a> {
    pub official: &'a [u8],
    pub independent_git_archive: &'a [u8],
}
pub type ComposerArchives<'a> = BTreeMap<(String, String), ComposerArchive<'a>>;

/// Narrow root direct-only archive-bound pair comparison. The caller must
/// separately establish the actual official Git object/blob and export policy
/// evidence; this cannot qualify a production runtime or approve an apply.
pub fn verify_archive_pair(
    before: (&[u8], &[u8]),
    after: (&[u8], &[u8]),
    changes: &[Change],
    proofs: &FixtureCatalog,
    archives: &ComposerArchives<'_>,
) -> Result<Vec<LockDelta>> {
    if archives.len() > 40 {
        return Err("Composer archive proof count limit".into());
    }
    let total = archives
        .values()
        .try_fold(0usize, |n, a| {
            n.checked_add(a.official.len())?
                .checked_add(a.independent_git_archive.len())
        })
        .ok_or("Composer archive proof byte overflow")?;
    if total > 32 * 1024 * 1024 {
        return Err("Aggregate Composer archive proof limit".into());
    }
    let mut expected = BTreeSet::new();
    for (manifest, lock) in [before, after] {
        let m = object(manifest)?;
        let l = object(lock)?;
        let idx = index(&l, proofs)?;
        let direct = validate_graph(&m, &idx)?;
        if direct.len() != idx.len() || idx.is_empty() || idx.len() > 20 {
            return Err("Only exact direct Composer archive scope qualified by this guard".into());
        }
        for (name, entry) in idx {
            let key = (name.clone(), entry.version.to_owned());
            let archive = archives
                .get(&key)
                .ok_or("Missing exact independently verified Composer archive")?;
            let source = entry.meta.get("source").ok_or("Missing exact Git source")?;
            let commit = source
                .get("reference")
                .and_then(Value::as_str)
                .ok_or("Missing exact Git source ref")?;
            if commit.len() != 40
                || !commit
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err("Unsupported Git ref".into());
            }
            let url = url::Url::parse(
                source
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or("Missing Git source URL")?,
            )?;
            let parts = url
                .path_segments()
                .ok_or("Missing Git source path")?
                .collect::<Vec<_>>();
            if url.host_str() != Some("github.com") || parts.len() != 2 {
                return Err("Unsupported Composer Git source path".into());
            }
            let repo = parts[1]
                .strip_suffix(".git")
                .ok_or("Expected canonical Git repository URL")?;
            let prefix = format!("{}-{}-{}", parts[0], repo, &commit[..7]);
            crate::archive_proof::compare_composer_archives(
                commit,
                &prefix,
                archive.official,
                archive.independent_git_archive,
            )?;
            expected.insert(key);
        }
    }
    if archives.keys().cloned().collect::<BTreeSet<_>>() != expected {
        return Err("Unapproved extra Composer archive proof".into());
    }
    verify_pair(before.0, before.1, after.0, after.1, changes, proofs)
}
pub fn verify_pair(
    before_manifest: &[u8],
    before_lock: &[u8],
    after_manifest: &[u8],
    after_lock: &[u8],
    changes: &[Change],
    proofs: &FixtureCatalog,
) -> Result<Vec<LockDelta>> {
    let old_m = object(before_manifest)?;
    let new_m = object(after_manifest)?;
    let mut old_l = object(before_lock)?;
    let mut new_l = object(after_lock)?;
    let old = index(&old_l, proofs)?;
    let new = index(&new_l, proofs)?;
    // Preserve actual resolver bytes for the signed journal. The strict parser
    // rejects duplicate JSON keys; semantic equality permits only formatting or
    // order differences, never a different nonselected value or approved target.
    if new_m != expected_manifest(&old_m, &old, changes, proofs)? {
        return Err("Candidate manifest differs from exact approved Composer changes".into());
    }
    let old_direct = validate_graph(&old_m, &old)?;
    let new_direct = validate_graph(&new_m, &new)?;
    if old_direct != new_direct {
        return Err("Composer direct package membership changed".into());
    }
    let selected: BTreeSet<_> = changes.iter().map(|c| c.name.clone()).collect();
    for change in changes {
        if new
            .get(&change.name)
            .is_none_or(|e| e.version != change.target)
        {
            return Err("Resolver did not lock the exact approved Composer target".into());
        }
    }
    let approved_old = closure(&old, selected.iter().cloned())?;
    let approved_new = closure(&new, selected.iter().cloned())?;
    let unselected: Vec<_> = old_direct
        .keys()
        .filter(|n| !selected.contains(*n))
        .cloned()
        .collect();
    let protected_old = closure(&old, unselected.clone())?;
    let protected_new = closure(&new, unselected)?;
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).cloned().collect();
    let mut delta = vec![];
    for name in keys {
        let a = old.get(&name);
        let b = new.get(&name);
        if a.zip(b)
            .is_some_and(|(a, b)| a.section == b.section && a.meta == b.meta)
        {
            continue;
        }
        if !approved_old.contains(&name) && !approved_new.contains(&name)
            || protected_old.contains(&name)
            || protected_new.contains(&name)
        {
            return Err("Unapproved or shared Composer lock dependency changed".into());
        }
        if a.is_some_and(|_| !approved_old.contains(&name))
            || b.is_some_and(|_| !approved_new.contains(&name))
        {
            return Err(
                "Composer dependency addition/removal is outside exact selected closure".into(),
            );
        }
        if a.zip(b).is_some_and(|(a, b)| {
            a.section != b.section || upgrade_version(b.version) <= upgrade_version(a.version)
        }) {
            return Err("Composer lock section move, downgrade or same-version rewrite".into());
        }
        if platform_requirements(a)? != platform_requirements(b)? {
            return Err(
                "Composer package platform requirements changed; runtime qualification needed"
                    .into(),
            );
        }
        delta.push(LockDelta {
            path: format!(
                "composer:.:{}:{name}",
                b.or(a).ok_or("Missing lock delta")?.section
            ),
            before: a.map(|e| e.version.into()),
            after: b.map(|e| e.version.into()),
            metadata_changed: true,
        });
    }
    // Only lock package arrays and content hash can change; all other metadata
    // including platform constraints, aliases, stability and plugin API stays exact.
    let old_hash = old_l.get("content-hash").cloned();
    let new_hash = new_l.get("content-hash").cloned();
    if old_hash == new_hash {
        return Err("Composer content hash did not change with manifest".into());
    }
    for field in ["packages", "packages-dev", "content-hash"] {
        old_l.as_object_mut().unwrap().remove(field);
        new_l.as_object_mut().unwrap().remove(field);
    }
    if old_l != new_l || delta.is_empty() {
        return Err("Unapproved Composer lock top-level change or empty delta".into());
    }
    Ok(delta)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    fn meta(name: &str, version: &str, requires: Value) -> Value {
        let reference = match version {
            "1.0.0" => "a",
            "1.1.0" => "b",
            "2.0.0" => "c",
            _ => "d",
        }
        .repeat(40);
        json!({"name":name,"version":version,"type":"library","source":{"type":"git","url":format!("https://github.com/{name}.git"),"reference":reference},"dist":{"type":"zip","url":format!("https://api.github.com/repos/{name}/zipball/{reference}"),"reference":reference},"require":requires})
    }
    fn catalog(releases: &[Value]) -> FixtureCatalog {
        let mut out = FixtureCatalog::new();
        for release in releases {
            let name = release["name"].as_str().unwrap();
            let v = release["version"].as_str().unwrap();
            let mut full = release.clone();
            full["version_normalized"] = json!(format!("{v}.0"));
            let entry = out
                .entry(name.into())
                .or_insert_with(|| json!({"package":{"name":name,"versions":{}}}));
            entry["package"]["versions"][v] = full;
        }
        out
    }
    pub(crate) fn raw(v: &Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }
    pub(crate) fn fixture() -> (Value, Value, Value, Vec<Change>, FixtureCatalog) {
        let a = meta("fixture/a", "1.0.0", json!({"fixture/t":"^1.0.0"}));
        let an = meta(
            "fixture/a",
            "1.1.0",
            json!({"fixture/t":"^2.0.0","fixture/new":"^1.0.0"}),
        );
        let b = meta("fixture/b", "1.0.0", json!({}));
        let b2 = meta("fixture/b", "1.1.0", json!({}));
        let t = meta("fixture/t", "1.0.0", json!({}));
        let t2 = meta("fixture/t", "2.0.0", json!({}));
        let n = meta("fixture/new", "1.0.0", json!({}));
        let m = json!({"name":"fixture/project","type":"project","require":{"php":"^8.3","fixture/a":"^1.0.0"},"require-dev":{"fixture/b":"1.0.0"},"autoload":{"psr-4":{"App\\":"src/"}}});
        let old = json!({"content-hash":"a".repeat(32),"packages":[a,t],"packages-dev":[b],"aliases":[],"minimum-stability":"stable","platform":{"php":"^8.3"},"platform-dev":[]});
        let new = json!({"content-hash":"b".repeat(32),"packages":[an,t2,n],"packages-dev":[b],"aliases":[],"minimum-stability":"stable","platform":{"php":"^8.3"},"platform-dev":[]});
        let proofs = catalog(&[a, an, b, b2, t, t2, n]);
        let changes = vec![Change {
            id: "composer:.:require:fixture/a".into(),
            category: "require".into(),
            name: "fixture/a".into(),
            from: "1.0.0".into(),
            declared: "^1.0.0".into(),
            target: "1.1.0".into(),
            update_type: "minor".into(),
        }];
        (m, old, new, changes, proofs)
    }
    #[test]
    fn exact_selected_manifest_and_transitive_delta() {
        let (m, old, new, changes, p) = fixture();
        let prepared = prepare_manifest(&raw(&m), &raw(&old), &changes, &p).unwrap();
        let updated: Value = serde_json::from_slice(&prepared).unwrap();
        let mut expected = m.clone();
        expected["require"]["fixture/a"] = json!("1.1.0");
        assert_eq!(updated, expected);
        let delta = verify_pair(&raw(&m), &raw(&old), &prepared, &raw(&new), &changes, &p).unwrap();
        assert_eq!(
            delta.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(),
            [
                "composer:.:packages:fixture/a",
                "composer:.:packages:fixture/new",
                "composer:.:packages:fixture/t"
            ]
        );
        assert_eq!(delta[1].before, None);
        assert_eq!(delta[1].after.as_deref(), Some("1.0.0"));
        assert_eq!(delta[2].before.as_deref(), Some("1.0.0"));
        assert_eq!(delta[2].after.as_deref(), Some("2.0.0"));
        let mut wrong = updated;
        wrong["require-dev"]["fixture/b"] = json!("1.1.0");
        assert!(verify_pair(&raw(&m), &raw(&old), &raw(&wrong), &raw(&new), &changes, &p).is_err());
    }
    #[test]
    fn rejects_unknown_origin_and_unselected_or_unreachable_changes() {
        let (m, old, new, changes, mut p) = fixture();
        let prepared = prepare_manifest(&raw(&m), &raw(&old), &changes, &p).unwrap();
        let mut altered = new.clone();
        altered["packages-dev"][0] = meta("fixture/b", "1.1.0", json!({}));
        assert!(
            verify_pair(
                &raw(&m),
                &raw(&old),
                &prepared,
                &raw(&altered),
                &changes,
                &p
            )
            .is_err()
        );
        let mut bad = new.clone();
        bad["packages"][0]["dist"]["url"] = json!("https://fixture.invalid/unsafe");
        assert!(verify_pair(&raw(&m), &raw(&old), &prepared, &raw(&bad), &changes, &p).is_err());
        let mut bad = new.clone();
        bad["packages"]
            .as_array_mut()
            .unwrap()
            .push(meta("fixture/b", "1.1.0", json!({})));
        assert!(verify_pair(&raw(&m), &raw(&old), &prepared, &raw(&bad), &changes, &p).is_err());
        let mut bad = new.clone();
        bad["platform"] = json!({"php":"^9"});
        assert!(verify_pair(&raw(&m), &raw(&old), &prepared, &raw(&bad), &changes, &p).is_err());
        p.remove("fixture/t");
        assert!(prepare_manifest(&raw(&m), &raw(&old), &changes, &p).is_err());
    }
    #[test]
    fn rejects_shared_closure_custom_scripts_platform_and_duplicate_inputs() {
        let (m, mut old, mut new, changes, mut p) = fixture();
        let shared = meta("fixture/b", "1.0.0", json!({"fixture/t":">=1.0.0"}));
        old["packages-dev"][0] = shared.clone();
        new["packages-dev"][0] = shared.clone();
        p.insert(
            "fixture/b".into(),
            catalog(&[shared]).remove("fixture/b").unwrap(),
        );
        let prepared = prepare_manifest(&raw(&m), &raw(&old), &changes, &p).unwrap();
        assert!(verify_pair(&raw(&m), &raw(&old), &prepared, &raw(&new), &changes, &p).is_err());
        for (key, v) in [
            ("repositories", json!([{"type":"path","url":"../other"}])),
            ("scripts", json!({"post-update-cmd":"echo unsafe"})),
            ("config", json!({"platform":{"php":"8.3"}})),
        ] {
            let mut b = m.clone();
            b[key] = v;
            assert!(prepare_manifest(&raw(&b), &raw(&old), &changes, &p).is_err());
        }
        assert!(
            prepare_manifest(br#"{"require":{},"require":{}}"#, &raw(&old), &changes, &p).is_err()
        );
        let mut changes = changes;
        changes[0].name = "php".into();
        assert!(prepare_manifest(&raw(&m), &raw(&old), &changes, &p).is_err());
    }
    #[test]
    fn exact_authenticated_inert_branch_alias_and_published_time() {
        let mut package = meta("fixture/a", "1.0.0", json!({}));
        package["extra"] = json!({"branch-alias":{"dev-master":"1.x-dev"}});
        package["published-time"] = json!("2021-11-05T16:53:27+00:00");
        let proof = catalog(&[package.clone()]);
        assert!(verified_package("fixture/a", &package, &proof).is_ok());
        let mut bad = package.clone();
        bad["extra"]["branch-alias"]["dev-master"] = json!("1.0.x-dev");
        assert!(verified_package("fixture/a", &bad, &proof).is_err()); // valid shape, not authenticated
        bad = package.clone();
        bad["published-time"] = json!("2021-11-06T16:53:27+00:00");
        assert!(verified_package("fixture/a", &bad, &proof).is_err());
        for extra in [
            json!({"branch-alias":{"dev-master":"2.x-dev"}}),
            json!({"branch-alias":{"dev-master":"1.x-dev"},"scripts":{"run":"fixture"}}),
            json!({"branch-alias":{"dev-unreviewed":"1.x-dev"}}),
            json!({"branch-alias":{"dev-master":"https://fixture.invalid/1.x-dev"}}),
            json!({"branch-alias":{}}),
        ] {
            let mut bad = package.clone();
            bad["extra"] = extra;
            let matching_proof = catalog(&[bad.clone()]);
            assert!(verified_package("fixture/a", &bad, &matching_proof).is_err()); // even matching catalog cannot authorize executable or unfamiliar metadata
        }
        let mut bad = package.clone();
        bad["published-time"] = json!("2021-99-99T16:53:27+00:00");
        let matching_proof = catalog(&[bad.clone()]);
        assert!(verified_package("fixture/a", &bad, &matching_proof).is_err());
        let mut bad = package.clone();
        bad.as_object_mut().unwrap().remove("published-time");
        assert!(verified_package("fixture/a", &bad, &proof).is_err());
        let mut bad = package.clone();
        bad["type"] = json!("composer-plugin");
        let matching_proof = catalog(&[bad.clone()]);
        assert!(verified_package("fixture/a", &bad, &matching_proof).is_err());
    }
    #[test]
    fn semantically_exact_candidate_format_but_never_duplicate_keys() {
        let (m, old, new, changes, p) = fixture();
        let prepared = prepare_manifest(&raw(&m), &raw(&old), &changes, &p).unwrap();
        let parsed: Value = serde_json::from_slice(&prepared).unwrap();
        let compact = raw(&parsed);
        assert_ne!(prepared, compact);
        assert!(verify_pair(&raw(&m), &raw(&old), &compact, &raw(&new), &changes, &p).is_ok());
        let mut duplicate = String::from_utf8(compact.clone()).unwrap();
        duplicate.insert_str(1, "\"name\":\"fixture/project\",");
        assert!(
            verify_pair(
                &raw(&m),
                &raw(&old),
                duplicate.as_bytes(),
                &raw(&new),
                &changes,
                &p
            )
            .is_err()
        );
        let mut unrelated = parsed;
        unrelated["extra"] = json!({"branch-alias":{"dev-master":"1.x-dev"}});
        assert!(
            verify_pair(
                &raw(&m),
                &raw(&old),
                &raw(&unrelated),
                &raw(&new),
                &changes,
                &p
            )
            .is_err()
        );
    }
    #[test]
    fn committed_pair_is_exact_clean_tracked_root() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let git = |args: &[&str]| repository::git(r, args).unwrap();
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        let (m, old, _, _, _) = fixture();
        let a = raw(&m);
        let b = raw(&old);
        fs::write(r.join("composer.json"), &a).unwrap();
        fs::write(r.join("composer.lock"), &b).unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "fixture"]);
        let scope = repository::scope(r, "main").unwrap();
        let d = Digests {
            manifest: scan::hash(&a),
            lock: Some(scan::hash(&b)),
        };
        assert_eq!(committed_root(&scope, &d).unwrap(), (a, b));
        fs::write(r.join("dirty.txt"), "fixture").unwrap();
        assert!(committed_root(&scope, &d).is_err());
        git(&["add", "dirty.txt"]);
        git(&["commit", "-m", "moved"]);
        assert!(committed_root(&scope, &d).is_err());
    }
}

#[cfg(test)]
pub(crate) mod local_profile;

#[cfg(test)]
pub(crate) mod local_source_provider;
