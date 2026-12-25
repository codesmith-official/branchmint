//! Narrow NuGet upgrade candidate validator. No runtime/registry execution,
//! no public origin assertion, and no callable apply path.
use crate::{Result, approval::Change, resolution::LockDelta};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use serde::{
    Deserialize, Deserializer,
    de::{Error as _, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    ops::Range as Span,
};
const MAX_XML: usize = 256 * 1024;
const MAX_LOCK: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 10000;
const MAX_DIRECT: usize = 1000;
const BLOCKED: &str = "NuGet upgrade is disabled: trusted isolated SDK runtime and independent nuget.org repository-signature/content-hash verification are not implemented.";

type Version = [u32; 3];
fn version(s: &str) -> Option<Version> {
    let mut v = [0; 3];
    let mut count = 0;
    for p in s.split('.') {
        if count >= 3
            || p.is_empty()
            || p.len() > 10
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.len() > 1 && p.starts_with('0')
        {
            return None;
        }
        v[count] = p.parse().ok()?;
        count += 1;
    }
    (count == 3).then_some(v)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range(Option<(Version, bool)>, Option<(Version, bool)>);
impl Range {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() > 80 {
            return None;
        }
        if let Some(v) = version(s) {
            return Some(Self(Some((v, true)), None));
        }
        if s.len() < 3 || !s.starts_with(['[', '(']) || !s.ends_with([']', ')']) {
            return None;
        }
        let a = s.starts_with('[');
        let b = s.ends_with(']');
        let inner = &s[1..s.len() - 1];
        if let Some((lo, hi)) = inner.split_once(',') {
            let lo = if lo.trim().is_empty() {
                if a {
                    return None;
                }
                None
            } else {
                Some((version(lo.trim())?, a))
            };
            let hi = if hi.trim().is_empty() {
                if b {
                    return None;
                }
                None
            } else {
                Some((version(hi.trim())?, b))
            };
            if matches!((lo,hi),(Some((x,xi)),Some((y,yi))) if x>y || x==y&&!(xi&&yi)) {
                return None;
            }
            return Some(Self(lo, hi));
        }
        let v = version(inner.trim())?;
        (a && b).then_some(Self(Some((v, true)), Some((v, true))))
    }
    fn contains(self, v: Version) -> bool {
        self.0.is_none_or(|(b, i)| v > b || i && v == b)
            && self.1.is_none_or(|(b, i)| v < b || i && v == b)
    }
    fn exact(v: Version) -> Self {
        Self(Some((v, true)), Some((v, true)))
    }
}
fn valid_name(s: &str) -> bool {
    crate::nuget::package_name(s)
}
fn valid_hash(s: &str) -> bool {
    s.len() == 88
        && STANDARD
            .decode(s)
            .is_ok_and(|b| b.len() == 64 && STANDARD.encode(b) == s)
}
fn project_name(path: &str) -> bool {
    path.len() <= 120
        && path.ends_with(".csproj")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && path
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !matches!(
            path.split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "AUX"
                | "NUL"
                | "PRN"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}
/// Check an already inspected immutable committed tree inventory. The caller
/// must separately prove every path is a regular tracked blob (not a symlink,
/// gitlink or generated file), tree discovery is complete, and ancestor/user
/// configuration cannot influence the isolated trusted SDK.
pub fn validate_scope(project_path: &str, lock_path: &str, tracked_paths: &[String]) -> Result<()> {
    if !project_name(project_path)
        || lock_path != "packages.lock.json"
        || tracked_paths.len() > 100_000
    {
        return Err("Expected exactly one root .csproj and conventional lock".into());
    }
    let mut paths = BTreeSet::new();
    for path in tracked_paths {
        if path.is_empty()
            || path.len() > 500
            || path.contains(['\\', ':', '\0'])
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".." || s.ends_with(['.', ' ']))
        {
            return Err("Unsafe committed project path".into());
        }
        let lower = path.to_ascii_lowercase();
        if !paths.insert(lower.clone()) {
            return Err("Ambiguous case-insensitive committed paths".into());
        }
        if path == project_path || path == lock_path {
            continue;
        }
        let name = lower.rsplit('/').next().unwrap_or("");
        if [
            ".csproj",
            ".fsproj",
            ".vbproj",
            ".proj",
            ".props",
            ".targets",
            ".sln",
            ".slnx",
            ".nuspec",
            ".lock.json",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
            || matches!(
                name,
                "nuget.config"
                    | "nugetdefaults.config"
                    | "packages.config"
                    | "global.json"
                    | "directory.build.rsp"
                    | "msbuild.rsp"
                    | "dotnet-tools.json"
            )
            || lower
                .split('/')
                .any(|p| matches!(p, ".nuget" | "obj" | "bin"))
        {
            return Err(
                "Multi-project, generated, custom or ambiguous build configuration unsupported"
                    .into(),
            );
        }
    }
    if !tracked_paths.iter().any(|s| s == project_path)
        || !tracked_paths.iter().any(|s| s == lock_path)
    {
        return Err("Required exact tracked project/lock pair absent".into());
    }
    Ok(())
}
#[derive(Debug)]
struct Ref {
    name: String,
    declared: String,
    span: Span<usize>,
}
struct Project {
    tfm: String,
    refs: BTreeMap<String, Ref>,
}
/// Full allowlist grammar, not a general XML parser. Any bytes outside the
/// deliberately tiny canonical SDK project subset fail; no entity expansion,
/// imports, tasks, conditions, wildcard references, properties or XML namespaces.
fn parse_project(bytes: &[u8]) -> Result<Project> {
    if bytes.len() > MAX_XML {
        return Err("NuGet project too large".into());
    }
    let s = std::str::from_utf8(bytes)?;
    let outer = Regex::new(
        r#"(?s)\A[\t\r\n ]*<Project[\t ]+Sdk="Microsoft\.NET\.Sdk"[\t ]*>[\t\r\n ]*<PropertyGroup>[\t\r\n ]*(?P<props>.*?)</PropertyGroup>[\t\r\n ]*<ItemGroup>(?P<items>.*?)</ItemGroup>[\t\r\n ]*</Project>[\t\r\n ]*\z"#,
    )?;
    // Dot matching newlines is explicit; a second nested group or tag cannot be
    // accepted because all captured contents are separately fully consumed.
    let captures = outer
        .captures(s)
        .ok_or("Unsupported .NET project XML shape")?;
    let props = captures.name("props").ok_or("Missing properties")?.as_str();
    let prop = Regex::new(
        r"\A[\t\r\n ]*<(TargetFramework|RestorePackagesWithLockFile|ImplicitUsings|Nullable)>([A-Za-z0-9.]+)</[A-Za-z]+>",
    )?;
    let mut rest = props;
    let mut values = BTreeMap::<String, String>::new();
    while !rest.trim().is_empty() {
        let c = prop
            .captures(rest)
            .ok_or("Unsupported .NET project property")?;
        let whole = c.get(0).unwrap();
        let key = c.get(1).unwrap().as_str();
        let val = c.get(2).unwrap().as_str();
        if !whole.as_str().ends_with(&format!("</{key}>"))
            || values.insert(key.into(), val.into()).is_some()
        {
            return Err("Duplicate or malformed property".into());
        }
        rest = &rest[whole.end()..];
    }
    let tfm = values
        .remove("TargetFramework")
        .ok_or("Single target framework required")?;
    if !Regex::new(r"\Anet[1-9][0-9]?\.[0-9]\z")?.is_match(&tfm)
        || values.remove("RestorePackagesWithLockFile").as_deref() != Some("true")
        || values
            .values()
            .any(|v| !matches!(v.as_str(), "enable" | "disable"))
    {
        return Err("Unsupported target framework or lock property".into());
    }
    let item = captures.name("items").ok_or("Missing direct items")?;
    let ref_re = Regex::new(
        r#"\A[\t\r\n ]*<PackageReference[\t ]+Include="([A-Za-z0-9._-]+)"[\t ]+Version="([0-9.\[\](), ]+)"[\t ]*/>"#,
    )?;
    let mut refs = BTreeMap::new();
    let mut offset = item.start();
    let mut rest = item.as_str();
    while !rest.trim().is_empty() {
        let c = ref_re.captures(rest).ok_or("Unsupported NuGet reference")?;
        let whole = c.get(0).unwrap();
        let n = c.get(1).unwrap();
        let v = c.get(2).unwrap();
        if !valid_name(n.as_str()) || Range::parse(v.as_str()).is_none() || refs.len() >= MAX_DIRECT
        {
            return Err("Malformed, non-numeric or excessive direct reference".into());
        }
        let key = n.as_str().to_ascii_lowercase();
        if refs
            .insert(
                key,
                Ref {
                    name: n.as_str().into(),
                    declared: v.as_str().into(),
                    span: offset + v.start()..offset + v.end(),
                },
            )
            .is_some()
        {
            return Err("Duplicate direct package reference".into());
        }
        offset += whole.end();
        rest = &rest[whole.end()..];
    }
    if refs.is_empty() {
        return Err("No direct NuGet dependencies".into());
    }
    Ok(Project { tfm, refs })
}
fn unique_map<'de, D, T>(d: D) -> std::result::Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Map<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
        type Value = BTreeMap<String, T>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("bounded map with unique case-insensitive keys")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut a: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            let mut names = BTreeSet::new();
            while let Some((k, v)) = a.next_entry::<String, T>()? {
                if out.len() >= MAX_ENTRIES || !names.insert(k.to_ascii_lowercase()) {
                    return Err(A::Error::custom("Duplicate or excessive map entries"));
                }
                out.insert(k, v);
            }
            Ok(out)
        }
    }
    d.deserialize_map(Map(std::marker::PhantomData))
}
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    #[serde(rename = "type")]
    kind: String,
    requested: Option<String>,
    resolved: String,
    content_hash: String,
    #[serde(default, deserialize_with = "unique_map")]
    dependencies: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    version: u32,
    #[serde(deserialize_with = "unique_map")]
    dependencies: BTreeMap<String, Entries>,
}
#[derive(Deserialize)]
struct Entries(#[serde(deserialize_with = "unique_map")] BTreeMap<String, Entry>);
fn parse_lock(bytes: &[u8], project: &Project) -> Result<BTreeMap<String, Entry>> {
    if bytes.len() > MAX_LOCK {
        return Err("NuGet lock too large".into());
    }
    let raw: Lock = serde_json::from_slice(bytes)?;
    if raw.version != 1 || raw.dependencies.len() != 1 {
        return Err("Unsupported lock version or multi-target lock".into());
    }
    let raw = raw
        .dependencies
        .get(&project.tfm)
        .ok_or("Project target framework differs from lock")?;
    let mut entries = BTreeMap::new();
    for (id, entry) in &raw.0 {
        if !valid_name(id) || !valid_hash(&entry.content_hash) || version(&entry.resolved).is_none()
        {
            return Err("Unverified or unsupported lock package metadata".into());
        }
        let key = id.to_ascii_lowercase();
        match entry.kind.as_str() {
            "Direct" => {
                let reference = project
                    .refs
                    .get(&key)
                    .ok_or("Lock direct package not declared in project")?;
                let requested = entry
                    .requested
                    .as_deref()
                    .and_then(Range::parse)
                    .ok_or("Invalid requested direct range")?;
                if Some(requested) != Range::parse(&reference.declared)
                    || !requested.contains(version(&entry.resolved).unwrap())
                {
                    return Err(
                        "Project direct declaration and lock request/resolution differ".into(),
                    );
                }
            }
            "Transitive" if entry.requested.is_none() && !project.refs.contains_key(&key) => {}
            _ => return Err("Unsupported dependency type or direct/transitive mismatch".into()),
        }
        entries.insert(key, entry.clone());
    }
    if project
        .refs
        .keys()
        .any(|k| entries.get(k).is_none_or(|e| e.kind != "Direct"))
    {
        return Err("Project direct package missing from lock".into());
    }
    // Every dependency edge must point to a known satisfying numeric package.
    // NuGet direct-wins and prerelease/complex resolution remain unsupported.
    for e in entries.values() {
        for (id, range) in &e.dependencies {
            if !valid_name(id)
                || !Range::parse(range)
                    .zip(
                        entries
                            .get(&id.to_ascii_lowercase())
                            .and_then(|e| version(&e.resolved)),
                    )
                    .is_some_and(|(r, v)| r.contains(v))
            {
                return Err("Unresolved or conflicting lock dependency edge".into());
            }
        }
    }
    let mut todo: Vec<_> = project.refs.keys().cloned().collect();
    let mut reachable = BTreeSet::new();
    while let Some(id) = todo.pop() {
        if reachable.insert(id.clone()) {
            todo.extend(
                entries[&id]
                    .dependencies
                    .keys()
                    .map(|x| x.to_ascii_lowercase()),
            );
        }
    }
    if reachable.len() != entries.len() {
        return Err("Orphaned transitive package".into());
    }
    Ok(entries)
}
fn selected<'a>(
    project_path: &str,
    project: &Project,
    lock: &BTreeMap<String, Entry>,
    changes: &'a [Change],
) -> Result<BTreeMap<String, &'a Change>> {
    if !project_name(project_path) || changes.is_empty() || changes.len() > MAX_DIRECT {
        return Err("Exact root .csproj and scoped direct selections required".into());
    }
    let mut selected = BTreeMap::new();
    for c in changes {
        let key = c.name.to_ascii_lowercase();
        let reference = project
            .refs
            .get(&key)
            .ok_or("Selected package is not direct")?;
        let entry = lock.get(&key).ok_or("Selected package not locked")?;
        let old = version(&entry.resolved).ok_or("Invalid current version")?;
        let new = version(&c.target).ok_or("Unsupported target version")?;
        let update = if old[0] != new[0] {
            "major"
        } else if old[1] != new[1] {
            "minor"
        } else {
            "patch"
        };
        if c.id != format!("nuget:{project_path}:{}:{key}", project.tfm)
            || c.category != format!("Direct \u{b7} {}", project.tfm)
            || c.name != reference.name
            || c.from != entry.resolved
            || entry.requested.as_deref() != Some(&c.declared)
            || new <= old
            || c.update_type != update
            || selected.insert(key, c).is_some()
        {
            return Err("Stale, duplicate or inexact NuGet selection".into());
        }
    }
    Ok(selected)
}
/// Produce review-only bytes; never authorize restore, prepare or application.
pub fn prepare_manifest(
    project_path: &str,
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
) -> Result<Vec<u8>> {
    let project = parse_project(manifest)?;
    let lock = parse_lock(lock, &project)?;
    let selected = selected(project_path, &project, &lock, changes)?;
    let mut edits: Vec<_> = selected
        .iter()
        .map(|(key, c)| (project.refs[key].span.clone(), format!("[{}]", c.target)))
        .collect();
    edits.sort_by_key(|(s, _)| std::cmp::Reverse(s.start));
    let mut bytes = manifest.to_vec();
    for (span, value) in edits {
        bytes.splice(span, value.bytes());
    }
    parse_project(&bytes)?;
    Ok(bytes)
}
/// Structural candidate check only. This does not establish package origin,
/// authenticate a resolver output, or make the result eligible for application.
pub fn inspect_candidate_pair(
    project_path: &str,
    old_manifest: &[u8],
    old_lock: &[u8],
    new_manifest: &[u8],
    new_lock: &[u8],
    changes: &[Change],
) -> Result<Vec<LockDelta>> {
    if prepare_manifest(project_path, old_manifest, old_lock, changes)? != new_manifest {
        return Err("Project changed beyond exact selected version byte spans".into());
    }
    let old_project = parse_project(old_manifest)?;
    let new_project = parse_project(new_manifest)?;
    let before = parse_lock(old_lock, &old_project)?;
    let after = parse_lock(new_lock, &new_project)?;
    let selected = selected(project_path, &old_project, &before, changes)?;
    for key in old_project.refs.keys() {
        let old = &before[key];
        let new = &after[key];
        if let Some(c) = selected.get(key) {
            if new.resolved != c.target
                || new.requested.as_deref().and_then(Range::parse)
                    != version(&c.target).map(Range::exact)
            {
                return Err("Prepared lock did not resolve exact selected direct target".into());
            }
        } else if old != new {
            return Err("Unselected direct lock entry changed".into());
        }
    }
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    let mut delta = vec![];
    for key in keys {
        let old = before.get(key);
        let new = after.get(key);
        if let (Some(a), Some(b)) = (old, new) {
            if a.resolved == b.resolved
                && (a.content_hash != b.content_hash || a.dependencies != b.dependencies)
            {
                return Err("Same version package content identity changed".into());
            }
            if a.kind != b.kind {
                return Err("Direct/transitive role changed".into());
            }
        }
        if old != new {
            delta.push(LockDelta {
                path: format!("nuget:{project_path}:{}:{key}", old_project.tfm),
                before: old.map(|e| e.resolved.clone()),
                after: new.map(|e| e.resolved.clone()),
                metadata_changed: old.zip(new).is_some_and(|(a, b)| a.resolved == b.resolved),
            });
        }
    }
    Ok(delta)
}
/// Deliberately unavailable. Matching public package-name/version is not source
/// evidence and a supplied fake proof must never enable transaction code.
pub fn verify_pair(
    project_path: &str,
    old_manifest: &[u8],
    old_lock: &[u8],
    new_manifest: &[u8],
    new_lock: &[u8],
    changes: &[Change],
) -> Result<Vec<LockDelta>> {
    inspect_candidate_pair(
        project_path,
        old_manifest,
        old_lock,
        new_manifest,
        new_lock,
        changes,
    )?;
    Err(BLOCKED.into())
}
pub fn upgrade_blocker() -> &'static str {
    BLOCKED
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn xml(v: &str) -> Vec<u8> {
        format!("<Project Sdk=\"Microsoft.NET.Sdk\">\r\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework><RestorePackagesWithLockFile>true</RestorePackagesWithLockFile></PropertyGroup>\r\n  <ItemGroup><PackageReference Include=\"Fixture.A\" Version=\"{v}\" /><PackageReference Include=\"Fixture.B\" Version=\"1.0.0\" /></ItemGroup>\r\n</Project>\r\n").into_bytes()
    }
    fn package(
        kind: &str,
        requested: Option<&str>,
        resolved: &str,
        h: u8,
        dependencies: Value,
    ) -> Value {
        let mut v = json!({"type":kind,"resolved":resolved,"contentHash":STANDARD.encode([h;64]),"dependencies":dependencies});
        if let Some(r) = requested {
            v["requested"] = json!(r)
        }
        v
    }
    fn lock(next: bool) -> Vec<u8> {
        serde_json::to_vec(&json!({"version":1,"dependencies":{"net8.0":{
            "Fixture.A": if next{package("Direct",Some("[2.0.0, 2.0.0]"),"2.0.0",3,json!({"New.Transitive":"[2.0.0, )"}))}else{package("Direct",Some("[1.0.0, )"),"1.0.0",1,json!({"Old.Transitive":"1.0.0"}))},
            "Fixture.B":package("Direct",Some("[1.0.0, )"),"1.0.0",2,json!({})),
            (if next{"New.Transitive"}else{"Old.Transitive"}):package("Transitive",None,if next{"2.0.0"}else{"1.0.0"},4,json!({}))
        }}})).unwrap()
    }
    fn change() -> Change {
        Change {
            id: "nuget:App.csproj:net8.0:fixture.a".into(),
            category: "Direct \u{b7} net8.0".into(),
            name: "Fixture.A".into(),
            from: "1.0.0".into(),
            declared: "[1.0.0, )".into(),
            target: "2.0.0".into(),
            update_type: "major".into(),
        }
    }
    #[test]
    fn tracked_scope_rejects_custom_and_multi_project() {
        let pair = vec![
            "App.csproj".into(),
            "packages.lock.json".into(),
            "Program.cs".into(),
        ];
        assert!(validate_scope("App.csproj", "packages.lock.json", &pair).is_ok());
        for name in [
            "src/Another.csproj",
            "Directory.Packages.props",
            "NuGet.Config",
            "obj/project.assets.json",
            "src/Imports.targets",
            "global.json",
            "App.CSPROJ",
            "../outside.txt",
        ] {
            let mut bad = pair.clone();
            bad.push(name.into());
            assert!(
                validate_scope("App.csproj", "packages.lock.json", &bad).is_err(),
                "{name}"
            );
        }
        assert!(validate_scope("App.csproj", "packages.lock.json", &pair[0..1]).is_err());
    }
    #[test]
    fn exact_edit_delta_and_runtime_gate() {
        let old = xml("1.0.0");
        let c = [change()];
        let new = prepare_manifest("App.csproj", &old, &lock(false), &c).unwrap();
        assert_eq!(new, xml("[2.0.0]"));
        let delta = inspect_candidate_pair("App.csproj", &old, &lock(false), &new, &lock(true), &c)
            .unwrap();
        assert_eq!(delta.len(), 3);
        assert!(
            delta
                .iter()
                .any(|d| d.path.ends_with(":new.transitive") && d.before.is_none())
        );
        assert!(
            delta
                .iter()
                .any(|d| d.path.ends_with(":old.transitive") && d.after.is_none())
        );
        assert!(
            verify_pair("App.csproj", &old, &lock(false), &new, &lock(true), &c)
                .unwrap_err()
                .to_string()
                .contains("disabled")
        );
    }
    #[test]
    fn arbitrary_import_condition_entity_and_duplicate_rejected() {
        let base = String::from_utf8(xml("1.0.0")).unwrap();
        for bad in [
            base.replace(
                "</Project>",
                "<Import Project=\"malicious.targets\" /></Project>",
            ),
            base.replace("<ItemGroup>", "<ItemGroup Condition=\"true\">"),
            base.replace(
                "<Project",
                "<!DOCTYPE Project [<!ENTITY e SYSTEM 'file:///x'>]><Project",
            ),
            base.replace("net8.0", "net8.0;net9.0"),
            base.replace(
                "</PropertyGroup>",
                "<TargetFramework>net8.0</TargetFramework></PropertyGroup>",
            ),
            base.replace("Fixture.B", "fixture.a"),
            base.replace("Microsoft.NET.Sdk", "Microsoft.NET.Sdk.Web"),
        ] {
            // The unchanged control is deliberately valid.
            if bad != base {
                assert!(parse_project(bad.as_bytes()).is_err(), "{bad}");
            }
        }
    }
    #[test]
    fn stale_approval_or_changed_unselected_entry_rejected() {
        let old = xml("1.0.0");
        let new = xml("[2.0.0]");
        let mut c = change();
        c.from = "0.1.0".into();
        assert!(prepare_manifest("App.csproj", &old, &lock(false), &[c]).is_err());
        let mut changed: Value = serde_json::from_slice(&lock(true)).unwrap();
        changed["dependencies"]["net8.0"]["Fixture.B"]["resolved"] = json!("1.1.0");
        assert!(
            inspect_candidate_pair(
                "App.csproj",
                &old,
                &lock(false),
                &new,
                &serde_json::to_vec(&changed).unwrap(),
                &[change()]
            )
            .is_err()
        );
        assert!(prepare_manifest("sub/App.csproj", &old, &lock(false), &[change()]).is_err());
    }
    #[test]
    fn unknown_hash_graph_duplicate_and_multi_target_rejected() {
        let p = parse_project(&xml("1.0.0")).unwrap();
        let raw = String::from_utf8(lock(false)).unwrap();
        let duplicate = raw.replace("\"version\":1", "\"version\":1,\"version\":1");
        assert!(parse_lock(duplicate.as_bytes(), &p).is_err());
        let mut bad: Value = serde_json::from_str(&raw).unwrap();
        bad["dependencies"]["net8.0"]["Fixture.A"]["contentHash"] = json!("fake");
        assert!(parse_lock(&serde_json::to_vec(&bad).unwrap(), &p).is_err());
        let mut bad: Value = serde_json::from_str(&raw).unwrap();
        bad["dependencies"]["net9.0"] = json!({});
        assert!(parse_lock(&serde_json::to_vec(&bad).unwrap(), &p).is_err());
        let mut bad: Value = serde_json::from_str(&raw).unwrap();
        bad["dependencies"]["net8.0"]["Fixture.A"]["dependencies"] = json!({"Unknown":"1.0.0"});
        assert!(parse_lock(&serde_json::to_vec(&bad).unwrap(), &p).is_err());
    }
}
