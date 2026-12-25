//! Bounded, read-only Composer reports for one selected Git snapshot.
//! Never starts Composer/PHP or queries a registry itself. A trusted caller
//! supplies exact-name consent and a fixed-origin registry transport.
use crate::{
    Result,
    repository::{self, Scope},
    scan::{self, Counts, Digests},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use url::Url;
const MAX_DIRECT: usize = 1000;
const MAX_LOCK: usize = 10000;
const MAX_VERSIONS: usize = 5000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Row {
    pub id: String,
    pub category: String,
    pub name: String,
    pub declared: Value,
    pub locked: Option<String>,
    pub registry_evidence: String,
    pub latest: Option<String>,
    pub wanted: Option<String>,
    pub recommended: Option<String>,
    pub update_type: Option<String>,
    pub status: String,
    pub actionable: bool,
    pub reason: String,
    pub reason_code: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    pub root: String,
    pub framework: String,
    pub ecosystem: String,
    pub source_digests: Option<Digests>,
    pub warnings: Vec<String>,
    pub rows: Vec<Row>,
    pub summary: Counts,
    pub complete: bool,
}
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanSet {
    pub reports: Vec<Report>,
    pub warnings: Vec<String>,
}
pub type FixtureCatalog = BTreeMap<String, Value>;
pub type MetadataResult = std::result::Result<Value, &'static str>;
pub enum Lookup<'a> {
    None,
    Fixture(&'a FixtureCatalog),
    Authorized {
        allowed_packages: &'a [String],
        fetch: &'a dyn Fn(&str) -> MetadataResult,
    },
}
pub fn package_name(name: &str) -> bool {
    fn part(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 100
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
    }
    name.len() <= 214
        && name
            .split_once('/')
            .is_some_and(|(a, b)| part(a) && part(b))
}
fn platform(name: &str) -> bool {
    matches!(
        name,
        "php" | "hhvm" | "composer" | "composer-plugin-api" | "composer-runtime-api"
    ) || name.starts_with("php-")
        || name.starts_with("ext-")
        || name.starts_with("lib-")
}
// Stable numeric Composer tags only. Short exact constraints are exact,
// zero-padded versions (not npm shorthand); a fourth component is allowed.
type Version = [u64; 4];
fn numeric(s: &str) -> Option<(Version, usize)> {
    let s = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    if s.is_empty() || s.len() > 80 {
        return None;
    }
    let mut out = [0u64; 4];
    let mut len = 0;
    for part in s.split('.') {
        if len >= 4 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[len] = part.parse().ok()?;
        len += 1;
    }
    Some((out, len))
}
fn bump(mut v: Version, at: usize) -> Option<Version> {
    v[at] = v[at].checked_add(1)?;
    for slot in &mut v[at + 1..] {
        *slot = 0;
    }
    Some(v)
}
#[derive(Clone, Copy)]
enum Cond {
    Eq(Version),
    Ne(Version),
    Gt(Version),
    Ge(Version),
    Lt(Version),
    Le(Version),
}
impl Cond {
    fn matches(self, v: Version) -> bool {
        match self {
            Self::Eq(x) => v == x,
            Self::Ne(x) => v != x,
            Self::Gt(x) => v > x,
            Self::Ge(x) => v >= x,
            Self::Lt(x) => v < x,
            Self::Le(x) => v <= x,
        }
    }
}
struct Constraint(Vec<Vec<Cond>>);
impl Constraint {
    // Reject aliases, stability flags, branches, VCS refs, malformed or
    // ambiguous constraints rather than guessing npm/Composer semantics.
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 512 || raw.contains(['@', '#', '\n', '\r', '\t']) {
            return None;
        }
        let mut groups = Vec::new();
        for group in raw.replace("||", "|").split('|') {
            if groups.len() >= 16 {
                return None;
            }
            let group = group.trim();
            if group.is_empty() || group.starts_with(',') || group.ends_with(',') {
                return None;
            }
            if group.contains(" - ") {
                let (lo, hi) = group.split_once(" - ")?;
                let (l, _) = numeric(lo.trim())?;
                let (h, n) = numeric(hi.trim())?;
                let upper = if n < 3 {
                    Cond::Lt(bump(h, n - 1)?)
                } else {
                    Cond::Le(h)
                };
                groups.push(vec![Cond::Ge(l), upper]);
                continue;
            }
            let group = group.replace(',', " ");
            let ts: Vec<_> = group.split_ascii_whitespace().collect();
            if ts.is_empty() || ts.len() > 32 {
                return None;
            }
            let mut conds = vec![];
            let mut i = 0;
            while i < ts.len() {
                let first = ts[i];
                i += 1;
                let owned;
                let token = if ["<", ">", "<=", ">=", "=", "==", "!=", "^", "~"].contains(&first) {
                    owned = format!("{}{}", first, ts.get(i)?);
                    i += 1;
                    owned.as_str()
                } else {
                    first
                };
                if token == "*" {
                    continue;
                }
                if let Some(prefix) = token.strip_suffix(".*") {
                    let (v, n) = numeric(prefix)?;
                    if n >= 4 {
                        return None;
                    }
                    conds.extend([Cond::Ge(v), Cond::Lt(bump(v, n - 1)?)]);
                    continue;
                }
                let (op, rest) = [">=", "<=", "!=", "==", "^", "~", ">", "<", "="]
                    .into_iter()
                    .find_map(|op| token.strip_prefix(op).map(|rest| (op, rest)))
                    .unwrap_or(("", token));
                let (v, n) = numeric(rest)?;
                match op {
                    "^" => {
                        let at = (0..n).find(|j| v[*j] != 0).unwrap_or(n - 1);
                        conds.extend([Cond::Ge(v), Cond::Lt(bump(v, at)?)]);
                    }
                    "~" => {
                        let at = n.saturating_sub(2);
                        conds.extend([Cond::Ge(v), Cond::Lt(bump(v, at)?)]);
                    }
                    ">=" => conds.push(Cond::Ge(v)),
                    "<=" => conds.push(Cond::Le(v)),
                    ">" => conds.push(Cond::Gt(v)),
                    "<" => conds.push(Cond::Lt(v)),
                    "!=" => conds.push(Cond::Ne(v)),
                    "=" | "==" | "" => conds.push(Cond::Eq(v)),
                    _ => return None,
                }
            }
            groups.push(conds);
        }
        Some(Self(groups))
    }
    fn matches(&self, v: Version) -> bool {
        self.0
            .iter()
            .any(|group| group.iter().all(|c| c.matches(v)))
    }
}

fn custom_repositories(manifest: &Value) -> bool {
    manifest.get("repositories").is_some_and(|v| match v {
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    })
}
fn same_digest_reference(r: &str) -> bool {
    matches!(r.len(), 40 | 64)
        && r.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn clean_url(u: &Url) -> bool {
    u.scheme() == "https"
        && u.port_or_known_default() == Some(443)
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Provenance {
    repo: String,
    reference: String,
}
/// GitHub source/dist is only a candidate, not proof of Packagist publication.
fn candidate(meta: &Value) -> Option<Provenance> {
    let source = meta.get("source")?;
    let dist = meta.get("dist")?;
    if source.get("type")?.as_str()? != "git" || dist.get("type")?.as_str()? != "zip" {
        return None;
    }
    let reference = source.get("reference")?.as_str()?;
    if !same_digest_reference(reference) || dist.get("reference")?.as_str()? != reference {
        return None;
    }
    let src = Url::parse(source.get("url")?.as_str()?).ok()?;
    let dst = Url::parse(dist.get("url")?.as_str()?).ok()?;
    if !clean_url(&src)
        || !clean_url(&dst)
        || src.host_str() != Some("github.com")
        || dst.host_str() != Some("api.github.com")
    {
        return None;
    }
    let repo = src.path().strip_prefix('/')?;
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !repo
        .split_once('/')
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('/'))
        || !repo
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(&c))
    {
        return None;
    }
    if dst.path() != format!("/repos/{repo}/zipball/{reference}") {
        return None;
    }
    Some(Provenance {
        repo: repo.to_owned(),
        reference: reference.to_owned(),
    })
}

/// Stable numeric tag and constraint parser reused by the stricter upgrade guard.
pub(crate) fn upgrade_version(tag: &str) -> Option<[u64; 4]> {
    numeric(tag).map(|v| v.0)
}
pub(crate) fn upgrade_constraint_matches(constraint: &str, tag: &str) -> bool {
    Constraint::parse(constraint)
        .zip(upgrade_version(tag))
        .is_some_and(|(c, v)| c.matches(v))
}
pub(crate) fn upgrade_platform(name: &str) -> bool {
    platform(name)
}
/// Exact full Packagist document, public source candidate, stable release identity.
pub(crate) fn upgrade_public_release<'a>(
    name: &str,
    tag: &str,
    catalog: &'a Value,
) -> Option<&'a Value> {
    if !package_name(name) {
        return None;
    }
    let version = upgrade_version(tag)?;
    let package = catalog.get("package")?;
    if package.get("name")?.as_str()? != name {
        return None;
    }
    let versions = package.get("versions")?.as_object()?;
    if versions.len() > MAX_VERSIONS {
        return None;
    }
    let release = versions.get(tag)?;
    if release.get("name")?.as_str()? != name
        || release.get("version")?.as_str()? != tag
        || upgrade_version(release.get("version_normalized")?.as_str()?)? != version
    {
        return None;
    }
    candidate(release)?;
    Some(release)
}

fn initialize_row(root: &str, cat: &str, name: &str, declared: &Value) -> Row {
    // Malformed keys may be enormous or contain credential-like URLs. Keep a
    // stable unique local row reference without echoing untrusted raw names.
    let safe = package_name(name)
        || (platform(name)
            && name.len() <= 214
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)));
    let id = if safe {
        name.to_owned()
    } else {
        format!("invalid-{}", crate::scan::hash(name.as_bytes()))
    };
    Row {
        id: format!("composer:{root}:{cat}:{id}"),
        category: cat.into(),
        name: if safe {
            name.into()
        } else {
            "Invalid package name".into()
        },
        declared: declared
            .as_str()
            .filter(|s| s.len() <= 512 && !s.contains("://"))
            .map(|s| Value::String(s.to_owned()))
            .unwrap_or(Value::Null),
        locked: None,
        registry_evidence: "unknown".into(),
        latest: None,
        wanted: None,
        recommended: None,
        update_type: None,
        status: "unknown".into(),
        actionable: false,
        reason: "Not checked".into(),
        reason_code: "not_checked".into(),
    }
}
fn reason(row: &mut Row, status: &str, code: &str, msg: &str) {
    row.status = status.into();
    row.reason_code = code.into();
    row.reason = msg.into();
}
fn locked_index(lock: &Value) -> Result<BTreeMap<String, Vec<&Value>>> {
    if !lock.is_object() {
        return Err("Invalid Composer lock object".into());
    }
    let mut index: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    let mut total = 0;
    for key in ["packages", "packages-dev"] {
        let group = lock
            .get(key)
            .and_then(Value::as_array)
            .ok_or("Malformed Composer lock packages")?;
        total += group.len();
        if total > MAX_LOCK {
            return Err("Composer lock package limit exceeded".into());
        }
        for meta in group {
            let name = meta
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| package_name(n))
                .ok_or("Malformed Composer lock package name")?;
            index.entry(name.to_owned()).or_default().push(meta);
        }
    }
    Ok(index)
}
fn metadata_versions<'a>(
    value: &'a Value,
    name: &str,
    locked: Version,
    origin: &Provenance,
) -> Option<Vec<(&'a str, Version)>> {
    // Official full JSON API shape, not minified v2 delta metadata.
    let package = value.get("package")?;
    if package.get("name")?.as_str()? != name {
        return None;
    }
    let versions = package.get("versions")?.as_object()?;
    if versions.len() > MAX_VERSIONS {
        return None;
    }
    let mut stable = Vec::new();
    let mut verified_lock = false;
    for (tag, meta) in versions {
        // A malformed numeric tag must not silently disappear from the
        // stable catalogue and cause a false "current" classification.
        let stable_tag = numeric(tag).map(|x| x.0);
        let Some(version) = meta.get("version").and_then(Value::as_str) else {
            if stable_tag.is_some() {
                return None;
            }
            continue;
        };
        let Some((v, _)) = numeric(version) else {
            if stable_tag.is_some() {
                return None;
            }
            continue;
        };
        if stable_tag != Some(v)
            || meta.get("name").and_then(Value::as_str) != Some(name)
            || meta
                .get("version_normalized")
                .and_then(Value::as_str)
                .and_then(numeric)
                .map(|x| x.0)
                != Some(v)
        {
            return None;
        }
        if v == locked {
            if candidate(meta).as_ref() != Some(origin) {
                return None;
            }
            verified_lock = true;
        }
        stable.push((version, v));
    }
    if !verified_lock || stable.is_empty() {
        return None;
    }
    Some(stable)
}
fn compare(
    row: &mut Row,
    raw: &Value,
    constraint: &Constraint,
    locked: Version,
    origin: &Provenance,
) {
    let Some(versions) = metadata_versions(raw, &row.name, locked, origin) else {
        reason(
            row,
            "unknown",
            "metadata_provenance",
            "Packagist metadata did not verify this exact locked package and source reference.",
        );
        return;
    };
    row.registry_evidence = "verified_packagist_metadata".into();
    let Some(latest) = versions.iter().max_by_key(|(_, v)| v) else {
        return;
    };
    let wanted = versions
        .iter()
        .filter(|(_, v)| constraint.matches(*v))
        .max_by_key(|(_, v)| v);
    row.latest = Some(latest.0.to_owned());
    row.wanted = wanted.map(|x| x.0.to_owned());
    let candidate = wanted
        .filter(|(_, v)| *v > locked)
        .or_else(|| (latest.1 > locked).then_some(latest));
    if let Some((name, v)) = candidate {
        row.recommended = Some((*name).to_owned());
        row.update_type = Some(
            if v[0] != locked[0] {
                "major"
            } else if v[1] != locked[1] {
                "minor"
            } else if v[2] != locked[2] {
                "patch"
            } else {
                "release"
            }
            .into(),
        );
        reason(
            row,
            "update_available",
            "composer_report_only",
            "A newer stable release exists; direct constraint comparison, not a Composer resolution. Composer upgrades are report-only.",
        );
    } else {
        reason(
            row,
            "up_to_date",
            "composer_report_only",
            "No newer stable release in verified metadata; Composer upgrades are report-only.",
        );
    }
}
struct ReportState {
    remaining: (usize, usize),
    cache: BTreeMap<String, MetadataResult>,
}
fn report_root(
    scope: &Scope,
    tree: &repository::ManifestTree,
    root: &str,
    working: bool,
    state: &mut ReportState,
    lookup: &Lookup<'_>,
    manifest: Vec<u8>,
) -> Result<Report> {
    let m: Value = serde_json::from_slice(&manifest)?;
    if !m.is_object() {
        return Err("Invalid Composer manifest object".into());
    }
    let mut warnings=vec!["Composer report-only: stable availability compares direct constraints, not resolved transitive/PHP compatibility. No Composer commands run.".into()];
    let lock = tree.read(
        scope,
        &repository::manifest_path(root, "composer.lock"),
        working,
        &mut state.remaining.0,
    )?;
    let mut lock_valid = true;
    let parsed_lock = lock
        .as_ref()
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok());
    let index = match parsed_lock.as_ref().map(locked_index) {
        Some(Ok(index)) => index,
        _ => {
            lock_valid = false;
            warnings.push(
                "Composer lock missing or invalid; resolved versions cannot be established.".into(),
            );
            BTreeMap::new()
        }
    };
    let custom = custom_repositories(&m);
    if custom {
        warnings.push("Custom Composer repositories configured; public lookup is withheld.".into());
    }
    if working {
        warnings.push("Working-tree Composer scan is read-only.".into());
    }
    let categories = ["require", "require-dev"];
    let framework = if categories.iter().any(|c| {
        m.get(c)
            .and_then(Value::as_object)
            .is_some_and(|o| o.contains_key("laravel/framework"))
    }) {
        "Laravel"
    } else {
        "PHP/Composer"
    };
    let direct_count = categories
        .iter()
        .filter_map(|c| m.get(c).and_then(Value::as_object))
        .map(|o| o.len())
        .sum::<usize>();
    if direct_count > state.remaining.1 {
        return Err("Composer aggregate row limit exceeded".into());
    }
    state.remaining.1 -= direct_count;
    let mut rows = vec![];
    for cat in categories {
        let Some(raw) = m.get(cat) else { continue };
        let declarations = raw
            .as_object()
            .ok_or("Malformed Composer requirements object")?;
        if rows.len() + declarations.len() > MAX_DIRECT {
            return Err("Composer direct package limit exceeded".into());
        }
        for (name, declared) in declarations {
            let mut row = initialize_row(root, cat, name, declared);
            let constraint = declared.as_str().and_then(Constraint::parse);
            if platform(name) {
                reason(
                    &mut row,
                    "unsupported",
                    "platform_requirement",
                    "PHP/platform requirement, not a Packagist package; installed PHP/extensions not inspected.",
                );
            } else if !package_name(name) {
                reason(
                    &mut row,
                    "unsupported",
                    "unsupported_package",
                    "Unsupported Composer package name.",
                );
            } else if let Some(entries) = index.get(name).filter(|e| e.len() == 1) {
                let meta = entries[0];
                row.locked = meta
                    .get("version")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 160)
                    .map(str::to_owned);
                let locked = row.locked.as_deref().and_then(numeric).map(|x| x.0);
                match (constraint.as_ref(), locked) {
                    (None, _) => reason(
                        &mut row,
                        "unsupported",
                        "unsupported_constraint",
                        "Unsupported stability, alias, branch or malformed Composer constraint.",
                    ),
                    (_, None) => reason(
                        &mut row,
                        "unsupported",
                        "unsupported_locked_version",
                        "Locked release is not a supported stable numeric tag.",
                    ),
                    (Some(c), Some(v)) if !c.matches(v) => reason(
                        &mut row,
                        "unknown",
                        "lock_mismatch",
                        "Locked version does not match the direct constraint; refresh the lock yourself.",
                    ),
                    (Some(c), Some(v)) => {
                        let origin = candidate(meta);
                        if custom {
                            row.registry_evidence = "custom_config".into();
                            reason(
                                &mut row,
                                "lookup_failed",
                                "registry_provenance",
                                "Custom Composer repositories; public lookup withheld.",
                            );
                        } else if let Some(origin) = origin {
                            row.registry_evidence = "implicit_packagist".into();
                            let response = match lookup {
                                Lookup::None => Err("registry_not_authorized"),
                                Lookup::Fixture(catalog) => {
                                    catalog.get(name).cloned().ok_or("metadata_failed")
                                }
                                Lookup::Authorized {
                                    allowed_packages,
                                    fetch,
                                } => {
                                    if !allowed_packages.iter().any(|p| p == name) {
                                        Err("package_not_authorized")
                                    } else {
                                        state
                                            .cache
                                            .entry(name.to_owned())
                                            .or_insert_with(|| fetch(name))
                                            .clone()
                                    }
                                }
                            };
                            match response {
                                Ok(data) => compare(&mut row, &data, c, v, &origin),
                                Err("registry_not_authorized" | "package_not_authorized") => {
                                    reason(
                                        &mut row,
                                        "lookup_failed",
                                        "registry_not_authorized",
                                        "Composer lock alone does not establish public origin. Explicitly approve this exact package name for Packagist lookup.",
                                    )
                                }
                                Err(_) => reason(
                                    &mut row,
                                    "lookup_failed",
                                    "metadata_failed",
                                    "Registry metadata unavailable; retry only after explicit permission.",
                                ),
                            }
                        } else {
                            row.registry_evidence = "unverified_origin".into();
                            reason(
                                &mut row,
                                "lookup_failed",
                                "registry_provenance",
                                "Locked Composer package origin is private, mixed, path-based or unverified.",
                            );
                        }
                    }
                }
            } else {
                reason(
                    &mut row,
                    "unknown",
                    "unresolved_lock",
                    "No unique direct package version in Composer lock (may be replaced/provided by another package).",
                );
            }
            rows.push(row);
        }
    }
    let summary = Counts {
        total: rows.len(),
        updates: rows
            .iter()
            .filter(|r| r.status == "update_available")
            .count(),
        actionable: 0,
        unchecked: rows
            .iter()
            .filter(|r| {
                matches!(
                    r.status.as_str(),
                    "unknown" | "unsupported" | "lookup_failed"
                )
            })
            .count(),
    };
    let complete = lock_valid && summary.unchecked == 0;
    Ok(Report {
        root: root.into(),
        framework: framework.into(),
        ecosystem: "composer".into(),
        source_digests: Some(Digests {
            manifest: scan::hash(&manifest),
            lock: lock.as_ref().map(|r| scan::hash(r)),
        }),
        warnings,
        rows,
        summary,
        complete,
    })
}

/// All discovered Composer roots are read independently of the npm scanner.
/// One malformed project cannot suppress another ecosystem's results.
pub fn scan(scope: &Scope, working: bool, lookup: Lookup<'_>) -> Result<ScanSet> {
    let tree = repository::ManifestTree::discover(scope, working)?;
    scan_with_tree(scope, working, lookup, &tree)
}
pub(crate) fn scan_with_tree(
    scope: &Scope,
    working: bool,
    lookup: Lookup<'_>,
    tree: &repository::ManifestTree,
) -> Result<ScanSet> {
    let mut set = ScanSet {
        reports: vec![],
        warnings: tree.warnings.clone(),
    };
    let mut state = ReportState {
        remaining: (repository::MANIFEST_SCAN_BYTES, MAX_DIRECT),
        cache: BTreeMap::new(),
    };
    for root in &tree.composer_roots {
        let raw = tree.read(
            scope,
            &repository::manifest_path(root, "composer.json"),
            working,
            &mut state.remaining.0,
        );
        let digest = raw.as_ref().ok().and_then(|m| m.as_ref()).map(|m| Digests {
            manifest: scan::hash(m),
            lock: None,
        });
        let entry=raw.and_then(|m| m.ok_or_else(||"Missing Composer manifest in selected snapshot".into()))
            .and_then(|manifest|report_root(scope,tree,root,working,&mut state,&lookup,manifest))
            .unwrap_or_else(|_|Report{
                root:root.clone(),framework:"PHP/Composer".into(),ecosystem:"composer".into(),source_digests:digest,
                warnings:vec!["Composer snapshot is missing, malformed, unsafe or exceeds bounded scan limits; results unavailable.".into()],
                rows:vec![],summary:Counts{total:0,updates:0,actionable:0,unchecked:0},complete:false,
            });
        set.reports.push(entry);
    }
    Ok(set)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs, path::Path};
    #[test]
    fn malformed_package_key_does_not_bloat_or_echo_unsafe_name() {
        let name = format!("https://fixture.invalid/{}", "x".repeat(50000));
        let row = initialize_row(".", "require", &name, &Value::String("^1.0".into()));
        assert_eq!(row.name, "Invalid package name");
        assert!(row.id.len() < 120);
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("fixture.invalid")
        );
        assert_ne!(
            row.id,
            initialize_row(".", "require", "bad?key", &Value::String("^1.0".into())).id
        );
        assert_eq!(
            initialize_row(".", "require", "ext-curl", &Value::String("*".into())).name,
            "ext-curl"
        );
    }

    fn meta(name: &str, version: &str, reference: &str) -> Value {
        let repo = name;
        let normalized = numeric(version).unwrap().0;
        json!({"name":name,"version":version,"version_normalized":format!("{}.{}.{}.{}",normalized[0],normalized[1],normalized[2],normalized[3]),
            "source":{"type":"git","url":format!("https://github.com/{repo}.git"),"reference":reference},
            "dist":{"type":"zip","url":format!("https://api.github.com/repos/{repo}/zipball/{reference}"),"reference":reference}})
    }
    fn metadata(name: &str, old: &Value, versions: &[&str]) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(old["version"].as_str().unwrap().to_owned(), old.clone());
        for v in versions {
            map.insert((*v).into(), meta(name, v, &"b".repeat(40)));
        }
        json!({"package":{"name":name,"versions":map}})
    }
    fn git(repo: &Path, args: &[&str]) {
        repository::git(repo, args).unwrap();
    }
    fn fixture() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        git(r, &["init", "-b", "main"]);
        git(r, &["config", "user.name", "Fixture"]);
        git(r, &["config", "user.email", "fixture@example.invalid"]);
        d
    }
    fn write_pair(root: &Path, m: Value, l: Value) {
        fs::create_dir_all(root).unwrap();
        fs::write(root.join("composer.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(root.join("composer.lock"), serde_json::to_vec(&l).unwrap()).unwrap();
    }
    #[test]
    fn composer_numeric_constraint_semantics() {
        let satisfies = |range: &str, version: &str| {
            Constraint::parse(range)
                .unwrap()
                .matches(numeric(version).unwrap().0)
        };
        assert!(satisfies("^1.2.3", "v1.9.5"));
        assert!(!satisfies("^1.2.3", "2.0"));
        assert!(satisfies("^0.3", "0.3.99"));
        assert!(!satisfies("^0.3", "0.4"));
        assert!(!satisfies("^0.0.3", "0.0.4"));
        assert!(satisfies("~1.2", "1.99.0"));
        assert!(!satisfies("~1.2.3", "1.3"));
        assert!(satisfies("1.0 - 2.0", "2.0.999"));
        assert!(!satisfies("1.0 - 2.0", "2.1.0"));
        assert!(satisfies(">=1.0 <2.0 || 3.2.*", "3.2.9"));
        assert!(!satisfies(">=1.0 <2.0 || 3.2.*", "3.3.0"));
        assert!(!satisfies("1.2", "1.2.1"));
        assert!(satisfies("1.2", "v1.2.0"));
        assert!(!satisfies(">= 1.0, !=1.2.3", "1.2.3"));
        assert!(Constraint::parse("dev-main").is_none());
        assert!(Constraint::parse("^1.2@beta").is_none());
        assert!(Constraint::parse(">1.*").is_none());
        assert!(numeric("1.0.0-RC1").is_none());
        assert!(numeric("1.2.3.4").is_some());
    }
    #[test]
    fn co_located_and_nested_root_exact_branch_and_updates() {
        let d = fixture();
        let r = d.path();
        let lock_a = meta("laravel/framework", "v11.1.0", &"a".repeat(40));
        let lock_b = meta("phpunit/phpunit", "10.0.0", &"a".repeat(40));
        write_pair(
            r,
            json!({"require":{"laravel/framework":"^11.0"},"require-dev":{"phpunit/phpunit":"^10.0"}}),
            json!({"packages":[lock_a.clone()],"packages-dev":[lock_b.clone()]}),
        );
        write_pair(
            &r.join("services/api"),
            json!({"require":{"laravel/framework":"^11.0"}}),
            json!({"packages":[lock_a.clone()],"packages-dev":[]}),
        );
        write_pair(
            &r.join("vendor/installed"),
            json!({"require":{}}),
            json!({"packages":[],"packages-dev":[]}),
        );
        fs::write(
            r.join("package.json"),
            r#"{"dependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();
        git(r, &["add", "."]);
        git(r, &["commit", "-m", "fixture"]);
        git(r, &["branch", "old"]);
        let mut catalog = FixtureCatalog::new();
        catalog.insert(
            "laravel/framework".into(),
            metadata("laravel/framework", &lock_a, &["v11.2.0", "v12.0.0"]),
        );
        catalog.insert(
            "phpunit/phpunit".into(),
            metadata("phpunit/phpunit", &lock_b, &["10.0.1"]),
        );
        let scope = repository::scope(r, "old").unwrap();
        let reports = scan(&scope, false, Lookup::Fixture(&catalog)).unwrap();
        assert_eq!(
            reports
                .reports
                .iter()
                .map(|p| p.root.as_str())
                .collect::<Vec<_>>(),
            [".", "services/api"]
        );
        let first = &reports.reports[0];
        assert_eq!(first.framework, "Laravel");
        assert_eq!(first.summary.updates, 2);
        assert!(first.complete);
        assert_eq!(first.rows[0].latest.as_deref(), Some("v12.0.0"));
        assert_eq!(first.rows[0].wanted.as_deref(), Some("v11.2.0"));
        assert_eq!(first.rows[0].update_type.as_deref(), Some("minor"));
        assert_eq!(first.rows[1].category, "require-dev");
        assert_eq!(first.rows[1].update_type.as_deref(), Some("patch"));
        assert!(first.rows.iter().all(|r| !r.actionable));
        // Old branch remains pinned despite new worktree contents.
        fs::write(
            r.join("composer.json"),
            r#"{"require":{"laravel/framework":"^12"}}"#,
        )
        .unwrap();
        let old = scan(
            &repository::scope(r, "old").unwrap(),
            false,
            Lookup::Fixture(&catalog),
        )
        .unwrap();
        assert_eq!(old.reports[0].rows[0].declared, json!("^11.0"));
        assert!(scan(&scope, true, Lookup::None).is_err());
        let working = scan(
            &repository::scope(r, "main").unwrap(),
            true,
            Lookup::Fixture(&catalog),
        )
        .unwrap();
        assert_eq!(working.reports[0].rows[0].reason_code, "lock_mismatch");
    }

    #[test]
    fn consent_provenance_and_private_packages_withheld() {
        use std::cell::RefCell;
        let d = fixture();
        let r = d.path();
        let public = meta("vendor/public", "1.0.0", &"a".repeat(40));
        let other = meta("vendor/other", "1.0.0", &"a".repeat(40));
        let mut private = meta("vendor/private", "1.0.0", &"a".repeat(40));
        private["source"]["url"] = json!("https://example.invalid/internal.git");
        write_pair(
            r,
            json!({"require":{"php":"^8.2","vendor/public":"^1.0","vendor/other":"^1.0","vendor/private":"^1.0","vendor/unresolved":"^1.0"}}),
            json!({"packages":[public.clone(),other,private],"packages-dev":[]}),
        );
        git(r, &["add", "."]);
        git(r, &["commit", "-m", "fixture"]);
        let scope = repository::scope(r, "main").unwrap();
        let calls = RefCell::new(Vec::<String>::new());
        let fetch = |name: &str| {
            calls.borrow_mut().push(name.into());
            Ok(metadata(name, &public, &["2.0.0"]))
        };
        let offline = scan(&scope, false, Lookup::None).unwrap();
        assert_eq!(offline.reports[0].summary.updates, 0);
        assert!(calls.borrow().is_empty());
        let allowed = vec!["vendor/public".into(), "vendor/private".into()];
        let reports = scan(
            &scope,
            false,
            Lookup::Authorized {
                allowed_packages: &allowed,
                fetch: &fetch,
            },
        )
        .unwrap();
        assert_eq!(*calls.borrow(), ["vendor/public"]);
        let report = &reports.reports[0];
        let row = |name: &str| report.rows.iter().find(|row| row.name == name).unwrap();
        assert_eq!(row("vendor/public").status, "update_available");
        assert_eq!(row("vendor/public").update_type.as_deref(), Some("major"));
        assert_eq!(
            row("vendor/public").registry_evidence,
            "verified_packagist_metadata"
        );
        assert_eq!(row("vendor/other").reason_code, "registry_not_authorized");
        assert_eq!(row("vendor/private").reason_code, "registry_provenance");
        assert_eq!(row("php").reason_code, "platform_requirement");
        assert_eq!(row("vendor/unresolved").reason_code, "unresolved_lock");
        let wrong = meta("vendor/public", "1.0.0", &"c".repeat(40));
        let wrong_data = metadata("vendor/public", &wrong, &["2.0.0"]);
        let invalid_fetch = |_: &str| Ok(wrong_data.clone());
        let result = scan(
            &scope,
            false,
            Lookup::Authorized {
                allowed_packages: &allowed,
                fetch: &invalid_fetch,
            },
        )
        .unwrap();
        assert_eq!(
            result.reports[0]
                .rows
                .iter()
                .find(|x| x.name == "vendor/public")
                .unwrap()
                .reason_code,
            "metadata_provenance"
        );
        write_pair(
            r,
            json!({"repositories":[{"type":"composer","url":"https://example.invalid/private"}],"require":{"vendor/public":"^1.0"}}),
            json!({"packages":[public.clone()],"packages-dev":[]}),
        );
        calls.borrow_mut().clear();
        let report = scan(
            &repository::scope(r, "main").unwrap(),
            true,
            Lookup::Authorized {
                allowed_packages: &allowed,
                fetch: &fetch,
            },
        )
        .unwrap();
        assert!(calls.borrow().is_empty());
        assert_eq!(report.reports[0].rows[0].registry_evidence, "custom_config");
    }
    #[test]
    fn missing_and_malformed_lock_are_incomplete_and_do_not_touch_network() {
        let d = fixture();
        let r = d.path();
        fs::write(
            r.join("composer.json"),
            r#"{"require":{"vendor/example":"^1.0"}}"#,
        )
        .unwrap();
        write_pair(
            &r.join("api"),
            json!({"require":{}}),
            json!({"packages":"bad"}),
        );
        git(r, &["add", "."]);
        git(r, &["commit", "-m", "fixture"]);
        let scope = repository::scope(r, "main").unwrap();
        let fetch = |_: &str| -> MetadataResult { panic!("unresolved package must not query") };
        let out = scan(
            &scope,
            false,
            Lookup::Authorized {
                allowed_packages: &["vendor/example".into()],
                fetch: &fetch,
            },
        )
        .unwrap();
        assert_eq!(out.reports.len(), 2);
        assert!(out.reports.iter().all(|r| !r.complete));
        assert!(out.reports.iter().any(|r| r.summary.unchecked == 1));
    }
}
