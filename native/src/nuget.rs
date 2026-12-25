//! Read-only comparison of NuGet lock snapshots, never MSBuild or restore.
use crate::{
    Result,
    composer::{Report, Row},
    repository::{self, ManifestTree, Scope},
    scan::{self, Counts, Digests},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub type MetadataResult = std::result::Result<Value, &'static str>;
pub type FixtureCatalog = BTreeMap<String, Value>;
pub enum Lookup<'a> {
    None,
    Fixture(&'a FixtureCatalog),
    Authorized {
        allowed_packages: &'a [String],
        fetch: &'a dyn Fn(&str) -> MetadataResult,
    },
}
const MAX_ROWS: usize = 1000;
const MAX_LOCK_ENTRIES: usize = 10000;
const MAX_TFMS: usize = 64;
const MAX_VERSIONS: usize = 5000;

/// NuGet IDs are case insensitive. Consent is canonical exact lowercase only.
pub fn package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
type Version = [u32; 4];
fn stable(s: &str) -> Option<Version> {
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let mut out = [0; 4];
    for (i, p) in s.split('.').enumerate() {
        if i >= 4 || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[i] = p.parse().ok()?;
    }
    Some(out)
}
#[derive(Clone, Copy)]
struct Range(Option<(Version, bool)>, Option<(Version, bool)>);
impl Range {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() > 128 {
            return None;
        }
        if let Some(v) = stable(s) {
            return Some(Self(Some((v, true)), None));
        }
        if !s.starts_with(['[', '(']) || !s.ends_with([']', ')']) || s.len() < 3 {
            return None;
        }
        let loinc = s.starts_with('[');
        let hiinc = s.ends_with(']');
        let inner = &s[1..s.len() - 1];
        let Some((lo, hi)) = inner.split_once(',') else {
            let v = stable(inner.trim())?;
            return (loinc && hiinc).then_some(Self(Some((v, true)), Some((v, true))));
        };
        let lo = if lo.trim().is_empty() {
            if loinc {
                return None;
            }
            None
        } else {
            Some((stable(lo.trim())?, loinc))
        };
        let hi = if hi.trim().is_empty() {
            if hiinc {
                return None;
            }
            None
        } else {
            Some((stable(hi.trim())?, hiinc))
        };
        if matches!((lo,hi),(Some((a,ai)),Some((b,bi))) if a>b || (a==b && !(ai&&bi))) {
            return None;
        }
        Some(Self(lo, hi))
    }
    fn matches(self, v: Version) -> bool {
        self.0.is_none_or(|(b, i)| v > b || i && v == b)
            && self.1.is_none_or(|(b, i)| v < b || i && v == b)
    }
}
fn safe_tfm(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".,=-_/".contains(&c))
}
fn safe_hash(s: &str) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    s.len() == 88 && STANDARD.decode(s).is_ok_and(|b| b.len() == 64)
}
fn row(project: &str, tfm: &str, name: &str, meta: &Value) -> Row {
    Row {
        id: format!("nuget:{project}:{tfm}:{}", name.to_ascii_lowercase()),
        category: format!("Direct · {tfm}"),
        name: name.into(),
        declared: meta
            .get("requested")
            .and_then(Value::as_str)
            .filter(|s| Range::parse(s).is_some())
            .map(|s| Value::String(s.into()))
            .unwrap_or(Value::Null),
        locked: meta
            .get("resolved")
            .and_then(Value::as_str)
            .filter(|s| stable(s).is_some())
            .map(str::to_owned),
        registry_evidence: "unknown".into(),
        latest: None,
        wanted: None,
        recommended: None,
        update_type: None,
        status: "unknown".into(),
        actionable: false,
        reason: "NuGet lock snapshot only; actual feed and current MSBuild graph are not verified."
            .into(),
        reason_code: "nuget_snapshot".into(),
    }
}
fn versions<'a>(data: &'a Value, name: &str, locked: Version) -> Option<Vec<(&'a str, Version)>> {
    let arr = data.get("versions")?.as_array()?;
    if arr.is_empty() || arr.len() > MAX_VERSIONS {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for x in arr {
        if !x.get("id")?.as_str()?.eq_ignore_ascii_case(name) {
            return None;
        }
        let s = x.get("version")?.as_str()?;
        let listed = x.get("listed")?.as_bool()?;
        if let Some(v) = stable(s) {
            if !seen.insert(v) {
                return None;
            }
            if listed {
                out.push((s, v));
            }
        } else {
            let (core, tag) = s.split_once('-')?;
            stable(core)?;
            if tag.len() > 128
                || tag.split('.').any(|p| {
                    p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return None;
            }
        }
    }
    seen.contains(&locked).then_some(out)
}
fn parse_lock(raw: &[u8], project: &str) -> Result<Vec<Row>> {
    let lock: Value = serde_json::from_slice(raw)?;
    // v2/v3 introduce central pinning/framework variants; fail closed.
    if lock.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("Unsupported NuGet lock version".into());
    }
    let deps = lock
        .get("dependencies")
        .and_then(Value::as_object)
        .ok_or("Invalid NuGet lock")?;
    if deps.is_empty() || deps.len() > MAX_TFMS {
        return Err("NuGet target framework bound".into());
    }
    let mut rows = vec![];
    let mut count = 0;
    for (tfm, packages) in deps {
        if !safe_tfm(tfm) {
            return Err("Invalid NuGet target framework".into());
        }
        let packages = packages
            .as_object()
            .ok_or("Invalid framework package group")?;
        count += packages.len();
        if count > MAX_LOCK_ENTRIES {
            return Err("NuGet lock entry limit".into());
        }
        let mut names = BTreeSet::new();
        for (name, meta) in packages {
            if !package_name(name) || !names.insert(name.to_ascii_lowercase()) {
                return Err("Invalid or ambiguous NuGet package ID".into());
            }
            match meta.get("type").and_then(Value::as_str) {
                Some("Direct") => {
                    if rows.len() >= MAX_ROWS {
                        return Err("NuGet direct row limit".into());
                    }
                    let mut r = row(project, tfm, name, meta);
                    let valid = r
                        .declared
                        .as_str()
                        .and_then(Range::parse)
                        .zip(r.locked.as_deref().and_then(stable))
                        .is_some_and(|(range, v)| range.matches(v))
                        && meta
                            .get("contentHash")
                            .and_then(Value::as_str)
                            .is_some_and(safe_hash);
                    if valid {
                        r.registry_evidence = "nuget_consent_candidate".into();
                        r.reason="Approve this exact ID for comparison with nuget.org; the lock does not identify its source feed.".into();
                        r.reason_code = "nuget_consent_required".into();
                        r.status = "lookup_failed".into();
                    }
                    rows.push(r);
                }
                Some("Transitive" | "Project") => {}
                _ => return Err("Unsupported NuGet dependency type".into()),
            }
        }
    }
    Ok(rows)
}
fn compare(r: &mut Row, raw: &Value) {
    let Some(v) = r.locked.as_deref().and_then(stable) else {
        return;
    };
    let Some(range) = r.declared.as_str().and_then(Range::parse) else {
        return;
    };
    let Some(list) = versions(raw, &r.name, v) else {
        r.reason_code = "nuget_metadata_unverified".into();
        r.reason="Public catalog did not contain a valid matching locked version; feed origin remains unknown.".into();
        return;
    };
    let Some(latest) = list.iter().max_by_key(|(_, n)| n) else {
        return;
    };
    let wanted = list
        .iter()
        .filter(|(_, n)| range.matches(*n))
        .max_by_key(|(_, n)| n);
    r.latest = Some(latest.0.into());
    r.wanted = wanted.map(|x| x.0.into());
    r.registry_evidence = "nuget_public_listed_only".into();
    r.reason_code = "nuget_catalog_unverified_origin".into();
    if latest.1 > v {
        r.status = "update_available".into();
        r.update_type = Some(
            if latest.1[0] != v[0] {
                "major"
            } else if latest.1[1] != v[1] {
                "minor"
            } else if latest.1[2] != v[2] {
                "patch"
            } else {
                "release"
            }
            .into(),
        );
        r.reason="Newer listed stable version on nuget.org; public comparison only. Actual feed, lock freshness and .NET compatibility are not verified; no upgrade recommendation.".into();
    } else {
        r.status = "unknown".into();
        r.reason="No newer listed stable version on nuget.org, but actual feed and lock freshness are not verified; package cannot be marked current.".into();
    }
}
pub(crate) fn scan_with_tree(
    scope: &Scope,
    working: bool,
    lookup: Lookup<'_>,
    tree: &ManifestTree,
) -> Vec<Report> {
    let mut reports = vec![];
    let mut remaining = repository::MANIFEST_SCAN_BYTES;
    let mut remaining_rows = MAX_ROWS;
    let mut cache: BTreeMap<String, MetadataResult> = BTreeMap::new();
    for project in &tree.nuget_projects {
        let mut r=Report{root:project.clone(),framework:".NET".into(),ecosystem:"nuget".into(),source_digests:None,warnings:vec![
            "NuGet lock snapshot only: direct packages per target framework; no MSBuild, restore, transitive resolution, or upgrades. Lock freshness and actual source feeds cannot be verified.".into()
        ],rows:vec![],summary:Counts{total:0,updates:0,unchecked:0,actionable:0},complete:false};
        let result = (|| -> Result<()> {
            let manifest = tree
                .read(scope, project, working, &mut remaining)?
                .ok_or("Missing .NET project")?;
            // Never parse/evaluate MSBuild XML, including imported files or commands.
            r.source_digests = Some(Digests {
                manifest: scan::hash(&manifest),
                lock: None,
            });
            let (dir, base) = project.rsplit_once('/').unwrap_or((".", project));
            let stem = base.rsplit_once('.').ok_or("Invalid .NET project path")?.0;
            let named = repository::manifest_path(dir, &format!("packages.{stem}.lock.json"));
            let default = repository::manifest_path(dir, "packages.lock.json");
            let siblings = tree.nuget_sibling_count(dir);
            let has_named = tree.has(scope, &named, working)?;
            let has_default = tree.has(scope, &default, working)?;
            let path = match (has_named, has_default, siblings) {
                (true, false, _) | (true, true, 2..) => named,
                (false, true, 1) => default,
                _ => return Err("Missing or ambiguous project lock".into()),
            };
            let lock = tree
                .read(scope, &path, working, &mut remaining)?
                .ok_or("Missing lock")?;
            r.source_digests.as_mut().unwrap().lock = Some(scan::hash(&lock));
            let mut rows = parse_lock(&lock, project)?;
            if rows.len() > remaining_rows {
                return Err("NuGet aggregate row limit".into());
            }
            remaining_rows -= rows.len();
            // Config file presence is conservative, irrespective of contents or case.
            let blocked = working || tree.nuget_config_present() || !tree.warnings.is_empty();
            if blocked {
                r.warnings.push("Working tree, incomplete discovery or custom/central NuGet/MSBuild configuration detected; public lookup withheld.".into())
            }
            for row in &mut rows {
                if row.registry_evidence != "nuget_consent_candidate" {
                    continue;
                }
                let name = row.name.to_ascii_lowercase();
                if blocked {
                    row.registry_evidence = "unknown".into();
                    row.reason_code = "nuget_custom_config".into();
                    row.reason =
                        "Registry lookup withheld for working-tree or custom configuration.".into();
                    continue;
                }
                let raw = match &lookup {
                    Lookup::None => None,
                    Lookup::Fixture(c) => c.get(&name).cloned().map(Ok),
                    Lookup::Authorized {
                        allowed_packages,
                        fetch,
                    } if allowed_packages.iter().any(|n| n == &name) => Some(
                        cache
                            .entry(name.clone())
                            .or_insert_with(|| fetch(&name))
                            .clone(),
                    ),
                    _ => None,
                };
                match raw {
                    Some(Ok(data)) => compare(row, &data),
                    Some(Err(_)) => {
                        row.reason_code = "nuget_lookup_failed".into();
                        row.reason = "Public NuGet catalog lookup failed.".into();
                    }
                    None => {}
                }
            }
            r.summary.total = rows.len();
            r.summary.updates = rows
                .iter()
                .filter(|r| r.status == "update_available")
                .count();
            r.summary.unchecked = rows.len() - r.summary.updates;
            r.rows = rows;
            Ok(())
        })();
        if result.is_err() {
            r.warnings.push("NuGet project lock is missing, ambiguous, malformed, unsafe or exceeds scan bounds. No complete result.".into())
        }
        reports.push(r);
    }
    reports
}
pub fn scan(scope: &Scope, working: bool, lookup: Lookup<'_>) -> Result<Vec<Report>> {
    let tree = ManifestTree::discover(scope, working)?;
    Ok(scan_with_tree(scope, working, lookup, &tree))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn stable_range_semantics() {
        assert!(Range::parse("1.2").unwrap().matches(stable("2.0").unwrap()));
        assert!(
            !Range::parse("[1.2]")
                .unwrap()
                .matches(stable("1.3").unwrap())
        );
        assert!(
            !Range::parse("[1.2,2.0)")
                .unwrap()
                .matches(stable("2.0").unwrap())
        );
        assert!(
            Range::parse("(,2.0]")
                .unwrap()
                .matches(stable("2.0").unwrap())
        );
        for r in ["1.*", "[1.0-beta, )", "[2,1]", "(1,1]", "[1,]"] {
            assert!(Range::parse(r).is_none(), "{r}")
        }
    }
    fn entry() -> Value {
        json!({"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","contentHash":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,[0u8;64])})
    }
    #[test]
    fn multi_target_and_unverified_catalog() {
        let lock = json!({"version":1,"dependencies":{"net8.0":{"Fixture.Package":entry(),"Transitive": {"type":"Transitive"}},"net9.0":{"Fixture.Package":entry()}}});
        let mut rows = parse_lock(&serde_json::to_vec(&lock).unwrap(), "src/Foo.csproj").unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].id, rows[1].id);
        compare(
            &mut rows[0],
            &json!({"versions":[{"id":"Fixture.Package","version":"1.0.0","listed":true},{"id":"fixture.package","version":"1.1.0","listed":true},{"id":"fixture.package","version":"2.0.0","listed":false},{"id":"fixture.package","version":"3.0.0-preview.1","listed":true}]}),
        );
        assert_eq!(rows[0].latest.as_deref(), Some("1.1.0"));
        assert_eq!(rows[0].status, "update_available");
        assert!(!rows[0].actionable);
        assert!(rows[0].recommended.is_none());
    }
    #[test]
    fn exact_branch_consent_and_config_blocks() {
        use std::{cell::Cell, fs};
        let d = tempfile::tempdir().unwrap();
        let repo = d.path();
        let git = |args: &[&str]| repository::git(repo, args).unwrap();
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/App.csproj"), "<Project />").unwrap();
        let lock = json!({"version":1,"dependencies":{"net8.0":{"Fixture.Package":entry(),"Private.Package":entry()},"net9.0":{"Fixture.Package":entry()}}});
        fs::write(
            repo.join("src/packages.lock.json"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        fs::write(repo.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "fixture"]);
        git(&["branch", "snapshot"]);
        let calls = Cell::new(0);
        let fetch = |name: &str| {
            assert_eq!(name, "fixture.package");
            calls.set(calls.get() + 1);
            Ok(
                json!({"versions":[{"id":name,"version":"1.0.0","listed":true},{"id":name,"version":"1.2.0","listed":true}]}),
            )
        };
        let allowed = vec!["fixture.package".into()];
        let lookup = || Lookup::Authorized {
            allowed_packages: &allowed,
            fetch: &fetch,
        };
        let scope = repository::scope(repo, "snapshot").unwrap();
        let reports = scan(&scope, false, lookup()).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(reports[0].rows.len(), 3);
        assert_eq!(reports[0].summary.updates, 2);
        assert!(!reports[0].complete);
        assert!(
            reports[0]
                .rows
                .iter()
                .filter(|r| r.name == "Private.Package")
                .all(|r| r.registry_evidence == "nuget_consent_candidate")
        );
        // Config on another branch cannot leak names; it blocks on its own branch.
        fs::write(repo.join("NuGet.Config"), "<configuration />").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "config"]);
        let scope = repository::scope(repo, "main").unwrap();
        let blocked = scan(&scope, false, lookup()).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(blocked[0].summary.updates, 0);
        assert!(
            blocked[0]
                .rows
                .iter()
                .all(|r| r.registry_evidence == "unknown")
        );
        let mixed = scan::scan(repo, "snapshot", false, scan::Lookup::None).unwrap();
        assert_eq!(mixed.nuget_reports.len(), 1);
        assert!(!mixed.complete());
    }
    #[test]
    fn malformed_and_ambiguous() {
        for data in [
            json!({"version":2,"dependencies":{}}),
            json!({"version":1,"dependencies":{"net8.0":{"A":entry(),"a":entry()}}}),
            json!({"version":1,"dependencies":{"net8.0":{"bad/name":entry()}}}),
        ] {
            assert!(parse_lock(&serde_json::to_vec(&data).unwrap(), "app.csproj").is_err())
        }
        assert!(
            versions(
                &json!({"versions":["1.0.0","bad"]}),
                "fixture.package",
                [1, 0, 0, 0]
            )
            .is_none()
        );
        assert!(
            versions(
                &json!({"versions":["2.0.0"]}),
                "fixture.package",
                [1, 0, 0, 0]
            )
            .is_none()
        );
    }
}
