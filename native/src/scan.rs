use crate::{
    Result, alternative_node, composer, npm, pnpm,
    repository::{self, Scope},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn object(raw: &[u8]) -> Result<Value> {
    let val: Value = serde_json::from_slice(raw)?;
    if !val.is_object() {
        return Err("Expected JSON object".into());
    }
    Ok(val)
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        _ => true,
    }
}
fn deps<'a>(v: &'a Value, category: &str) -> Option<&'a Map<String, Value>> {
    v.get(category).and_then(Value::as_object)
}
fn valid_deps(v: &Value, category: &str) -> bool {
    match v.get(category) {
        None => true,
        Some(d) => d
            .as_object()
            .is_some_and(|o| o.iter().all(|(n, s)| npm::package_name(n) && s.is_string())),
    }
}
fn locked_match(m: &Value, l: &Value) -> bool {
    let Some(root) = l
        .get("packages")
        .and_then(|p| p.get(""))
        .filter(|v| v.is_object())
    else {
        return false;
    };
    npm::DIRECT.iter().all(|c| {
        valid_deps(m, c)
            && valid_deps(root, c)
            && deps(m, c).map_or_else(Map::new, Clone::clone)
                == deps(root, c).map_or_else(Map::new, Clone::clone)
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Digests {
    pub manifest: String,
    pub lock: Option<String>,
}
struct Context {
    m: Value,
    l: Value,
    pnpm: Option<pnpm::Lock>,
    alternate: Option<alternative_node::Lock>,
    ecosystem: String,
    warnings: Vec<String>,
    workspaces: bool,
    custom_config: bool,
    nested_lookup_blocked: bool,
    extra_lock: bool,
    pub_tree: bool,
    lock_match: bool,
    lock_version: bool,
    has_lock: bool,
    digests: Digests,
    evidence: BTreeMap<String, &'static str>,
}
impl Context {
    fn load(scope: &Scope, working: bool) -> Result<Self> {
        Self::load_with(
            scope,
            working,
            &mut |name| repository::snapshot_file(scope, name, working),
            &|name| repository::snapshot_has(scope, name, working),
            false,
            false,
        )
    }
    fn load_nested(
        scope: &Scope,
        working: bool,
        tree: &repository::ManifestTree,
        root: &str,
        remaining: &mut usize,
    ) -> Result<Self> {
        // Parent workspaces may share a lock/importer; do not assume an
        // independent nested dependency can be resolved there.
        let mut ancestor_workspace =
            tree.ancestor_has(scope, root, "pnpm-workspace.yaml", working)?;
        let mut prefix = String::new();
        let segments: Vec<_> = root.split('/').collect();
        for ancestor in std::iter::once(".".to_owned()).chain(
            segments
                .iter()
                .take(segments.len().saturating_sub(1))
                .map(|part| {
                    if !prefix.is_empty() {
                        prefix.push('/');
                    }
                    prefix.push_str(part);
                    prefix.clone()
                }),
        ) {
            match tree.read(
                scope,
                &repository::manifest_path(&ancestor, "package.json"),
                working,
                remaining,
            ) {
                Ok(Some(raw)) => match object(&raw) {
                    Ok(m) => ancestor_workspace |= truthy(m.get("workspaces")),
                    Err(_) => ancestor_workspace = true,
                },
                Ok(None) => (),
                Err(_) => ancestor_workspace = true,
            }
        }
        Self::load_with(
            scope,
            working,
            &mut |name| {
                tree.read(
                    scope,
                    &repository::manifest_path(root, name),
                    working,
                    remaining,
                )
            },
            &|name| {
                if [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"].contains(&name) {
                    tree.ancestor_has(scope, root, name, working)
                } else {
                    tree.has(scope, &repository::manifest_path(root, name), working)
                }
            },
            true,
            ancestor_workspace,
        )
    }
    fn load_with(
        scope: &Scope,
        working: bool,
        read: &mut dyn FnMut(&str) -> Result<Option<Vec<u8>>>,
        has: &dyn Fn(&str) -> Result<bool>,
        nested: bool,
        ancestor_workspace: bool,
    ) -> Result<Self> {
        let raw = read("package.json")?.ok_or("No Node package.json on selected snapshot")?;
        let lock_raw = read("package-lock.json")?;
        let shrinkwrap = has("npm-shrinkwrap.json")?;
        let pnpm_raw = read("pnpm-lock.yaml")?;
        let pnpm = pnpm_raw.is_some();
        let yarn_raw = read("yarn.lock")?;
        let yarn = yarn_raw.is_some();
        let bun_raw = read("bun.lock")?;
        let bun_binary = has("bun.lockb")?;
        let bun = bun_raw.is_some() || bun_binary;
        let custom_config = has(".npmrc")?
            || (yarn && (has(".yarnrc")? || has(".yarnrc.yml")?))
            || (bun && has("bunfig.toml")?);
        let m = object(&raw)?;
        let l = lock_raw
            .as_ref()
            .map(|r| object(r))
            .transpose()?
            .unwrap_or(Value::Null);
        let ecosystem = if shrinkwrap {
            "npm-shrinkwrap"
        } else if pnpm {
            "pnpm"
        } else if yarn {
            "yarn"
        } else if bun {
            "bun"
        } else {
            m.get("packageManager")
                .and_then(Value::as_str)
                .and_then(|s| s.split('@').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("npm")
        }
        .to_owned();
        let has_lock = lock_raw.is_some();
        let lock_version = matches!(
            l.get("lockfileVersion").and_then(Value::as_u64),
            Some(2 | 3)
        );
        let extra_lock = shrinkwrap || pnpm || yarn || bun;
        let workspaces = truthy(m.get("workspaces"));
        let mut warnings = Vec::new();
        let pnpm_lock = if ecosystem == "pnpm" && !has_lock && !shrinkwrap && !yarn && !bun {
            pnpm_raw
                .as_ref()
                .and_then(|bytes| match pnpm::Lock::parse(bytes) {
                    Ok(lock) => Some(lock),
                    Err(_) => {
                        warnings.push(
                            "Invalid or unsupported pnpm lockfile; resolved versions unavailable."
                                .into(),
                        );
                        None
                    }
                })
        } else {
            None
        };
        let alternate = if m
            .get("packageManager")
            .and_then(Value::as_str)
            .is_none_or(|s| s.split_once('@').is_some_and(|(name, _)| name == ecosystem))
            && !has_lock
            && !shrinkwrap
            && !pnpm
            && !(yarn && bun)
            && !bun_binary
        {
            let parsed = if yarn {
                yarn_raw.as_deref().map(alternative_node::Lock::yarn)
            } else {
                bun_raw.as_deref().map(alternative_node::Lock::bun)
            };
            parsed.and_then(|r| match r {
                Ok(lock) => Some(lock),
                Err(_) => {
                    warnings.push(
                        "Invalid or unsupported Yarn/Bun lock; resolved versions unavailable."
                            .into(),
                    );
                    None
                }
            })
        } else {
            None
        };
        if !has_lock && pnpm_lock.is_none() && alternate.is_none() {
            warnings.push(
                "No supported package-manager lockfile; resolved versions cannot be inferred."
                    .into(),
            );
        }
        if has_lock && !lock_version {
            warnings.push("Only npm lockfile v2/v3 supported for preparing changes.".into());
        }
        if workspaces {
            warnings.push(
                "Workspace lock/importer resolution is limited; preparing upgrades disabled."
                    .into(),
            );
        }
        if custom_config {
            warnings.push("Project package-manager configuration detected; public network lookup and prepare are disabled to protect registry configuration.".into());
        }
        if alternate.is_some() {
            warnings.push(
                "Yarn/Bun scan is read-only; this scan runs no package-manager commands. Check local portal readiness for eligible root selected upgrades."
                    .into(),
            );
        } else if pnpm_lock.is_some() {
            warnings.push("pnpm v9 reports compare versions; this scan does not apply changes. Check local portal readiness for eligible selected upgrades.".into());
        } else if ecosystem != "npm" {
            warnings.push(format!(
                "Detected {ecosystem}; this lock format has no eligible native upgrade workflow."
            ));
        }
        if extra_lock && alternate.is_none() && pnpm_lock.is_none() {
            warnings.push(
                "Conflicting/unsupported package manager lock detected; prepare disabled.".into(),
            );
        }
        if scope.dirty && !working {
            warnings.push("Current working tree has changes. This scan reads the selected committed branch, not unsaved files.".into());
        }
        if working {
            warnings.push(
                "Working-tree scan is read-only. Resolve local changes yourself and recheck a clean checkout before approval."
                    .into(),
            );
        }
        let pub_tree = l
            .get("packages")
            .and_then(Value::as_object)
            .is_some_and(|o| {
                o.iter().all(|(p, meta)| {
                    p.is_empty()
                        || npm::lock_name(p).is_some_and(|n| {
                            npm::evidence(meta, &n) == "public_npm"
                                && meta
                                    .get("version")
                                    .and_then(Value::as_str)
                                    .and_then(npm::strict_version)
                                    .is_some()
                        })
                })
            });
        let lock_match = locked_match(&m, &l);
        let locks = [has_lock, shrinkwrap, pnpm, yarn, bun]
            .into_iter()
            .filter(|x| *x)
            .count();
        let nested_lookup_blocked = nested
            && (ancestor_workspace
                || workspaces
                || locks != 1
                || !(ecosystem == "npm" && lock_version && lock_match
                    || ecosystem == "pnpm" && pnpm_lock.is_some()
                    || alternate.is_some()));
        if nested_lookup_blocked {
            warnings.push("Nested Node scope has a workspace, unsupported or conflicting lock, or unresolved root declarations; public metadata lookup was withheld.".into());
        }
        let digests = Digests {
            manifest: hash(&raw),
            lock: lock_raw
                .as_ref()
                .or(pnpm_raw.as_ref())
                .or(yarn_raw.as_ref())
                .or(bun_raw.as_ref())
                .map(|r| hash(r)),
        };
        let evidence = pnpm_lock
            .as_ref()
            .map(|p| p.evidence.clone())
            .or_else(|| alternate.as_ref().map(|p| p.evidence.clone()))
            .unwrap_or_else(|| npm::index(&l));
        Ok(Self {
            m,
            l,
            pnpm: pnpm_lock,
            alternate,
            ecosystem,
            warnings,
            workspaces,
            custom_config,
            nested_lookup_blocked,
            extra_lock,
            pub_tree,
            lock_match,
            lock_version,
            has_lock,
            digests,
            evidence,
        })
    }
    fn framework(&self) -> &'static str {
        let has = |name| {
            npm::DIRECT
                .iter()
                .any(|k| deps(&self.m, k).is_some_and(|d| d.contains_key(name)))
        };
        for (n, f) in [
            ("next", "Next.js"),
            ("react", "React"),
            ("vue", "Vue"),
            ("@angular/core", "Angular"),
            ("svelte", "Svelte"),
            ("express", "Express"),
        ] {
            if has(n) {
                return f;
            }
        }
        "Node.js/npm"
    }
    fn provenance(&self, name: &str) -> String {
        if self.custom_config {
            "custom_config"
        } else {
            self.evidence.get(name).copied().unwrap_or("unknown")
        }
        .to_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Row {
    pub id: String,
    pub category: String,
    pub name: Option<String>,
    pub declared: Value,
    pub locked: Option<String>,
    pub override_path: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_versions: Option<Vec<String>>,
    pub registry_evidence: String,
    pub range: Option<String>,
    pub latest: Option<String>,
    pub wanted: Option<String>,
    pub recommended: Option<String>,
    pub update_type: Option<String>,
    pub status: String,
    pub actionable: bool,
    pub reason: Option<String>,
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_targets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_source: Option<String>,
}
fn row(
    ctx: &Context,
    id: String,
    category: &str,
    name: Option<String>,
    declared: Value,
    override_path: Option<Vec<String>>,
) -> Row {
    let observed_versions = override_path.as_ref().map(|_| {
        name.as_deref()
            .map(|n| npm::locked_occurrences(&ctx.l, n))
            .unwrap_or_default()
    });
    let locked = match &observed_versions {
        Some(v) if v.len() == 1 => Some(v[0].clone()),
        Some(_) => None,
        None => name.as_deref().and_then(|n| {
            if let Some(p) = &ctx.alternate {
                p.direct(category, n, &declared).map(|e| e.version)
            } else if matches!(ctx.ecosystem.as_str(), "yarn" | "bun") {
                None
            } else if let Some(p) = &ctx.pnpm {
                p.direct(category, n, &declared)
            } else {
                npm::locked(&ctx.l, n)
            }
        }),
    };
    let registry_evidence = ctx.provenance(name.as_deref().unwrap_or(""));
    Row {
        id,
        category: category.into(),
        name,
        declared,
        locked,
        override_path,
        observed_versions,
        registry_evidence,
        range: None,
        latest: None,
        wanted: None,
        recommended: None,
        update_type: None,
        status: "unknown".into(),
        actionable: false,
        reason: None,
        reason_code: None,
        allowed_targets: None,
        registry_source: None,
    }
}
fn override_rows(
    ctx: &Context,
    value: &Value,
    path: &mut Vec<String>,
    rows: &mut Vec<Row>,
    count: &mut usize,
) -> Result<()> {
    if path.len() > 12 || *count > 500 {
        return Err("Override tree exceeds safety limits".into());
    }
    let obj = value.as_object().ok_or("Malformed overrides object")?;
    for (key, value) in obj {
        if value.is_string() {
            *count += 1;
            if *count > 500 {
                return Err("Override tree exceeds safety limits".into());
            }
            let effective = if key == "." {
                path.last().map(String::as_str)
            } else {
                Some(key.as_str())
            };
            let name = effective
                .map(|s| match s.rfind('@') {
                    Some(i) if i > 0 => s[..i].to_owned(),
                    _ => s.to_owned(),
                })
                .filter(|s| !s.is_empty());
            path.push(key.clone());
            rows.push(row(
                ctx,
                format!("override:{}", serde_json::to_string(path)?),
                "overrides",
                name,
                value.clone(),
                Some(path.clone()),
            ));
            path.pop();
        } else if value.is_object() {
            path.push(key.clone());
            override_rows(ctx, value, path, rows, count)?;
            path.pop();
        } else {
            return Err("Malformed override value".into());
        }
    }
    Ok(())
}
fn rows(ctx: &Context) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    for category in npm::DIRECT {
        if let Some(d) = deps(&ctx.m, category) {
            for (n, v) in d {
                rows.push(row(
                    ctx,
                    format!("{category}:{n}"),
                    category,
                    Some(n.clone()),
                    v.clone(),
                    None,
                ));
            }
        }
    }
    if let Some(o) = ctx.m.get("overrides") {
        override_rows(ctx, o, &mut Vec::new(), &mut rows, &mut 0)?;
    }
    if rows.len() > 1000 {
        return Err("More than 1000 root entries; alpha safety limit".into());
    }
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub versions: Vec<String>,
    pub latest: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}
pub type Catalog = BTreeMap<String, Metadata>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupFailure {
    pub code: &'static str,
    pub reason: &'static str,
}
pub type LookupResult = std::result::Result<Metadata, LookupFailure>;
#[derive(Clone, Copy)]
pub enum Lookup<'a> {
    None,
    Offline(&'a Catalog),
    Public {
        allowed_scopes: &'a [String],
        fetch: &'a dyn Fn(&str) -> LookupResult,
    },
}
impl Lookup<'_> {
    fn registry(&self) -> &'static str {
        match self {
            Self::None => "not-authorized",
            Self::Offline(_) => "fixture/catalog",
            Self::Public { .. } => "public-npm",
        }
    }
    fn fetch_alternate(&self, ctx: &Context, n: &str) -> LookupResult {
        let failure = |code, reason| Err(LookupFailure { code, reason });
        if ctx.alternate.is_none()
            || ctx.custom_config
            || ctx.workspaces
            || ctx.nested_lookup_blocked
            || !matches!(
                ctx.provenance(n).as_str(),
                "public_npm" | "implicit_yarn" | "implicit_bun"
            )
        {
            return failure(
                "registry_provenance",
                "Public lookup withheld: workspace or package origin is ambiguous.",
            );
        }
        match self {
            Self::Public {
                allowed_scopes,
                fetch,
            } if allowed_scopes.iter().any(|entry| entry == n) => fetch(n),
            Self::Offline(c) => c.get(n).cloned().ok_or(LookupFailure {
                code: "metadata_failed",
                reason: "Fixture metadata unavailable.",
            }),
            _ => failure(
                "registry_not_authorized",
                "Explicitly authorize this exact Yarn/Bun package name before public lookup.",
            ),
        }
    }
    fn fetch(&self, ctx: &Context, n: &str) -> LookupResult {
        if ctx.nested_lookup_blocked {
            return Err(LookupFailure {
                code: "registry_provenance",
                reason: "Nested workspace or lock provenance is ambiguous; no public lookup.",
            });
        }
        match self {
            Self::None => Err(LookupFailure {
                code: "registry_not_authorized",
                reason: "No registry lookup authorized",
            }),
            Self::Offline(c) => c.get(n).cloned().ok_or(LookupFailure {
                code: "metadata_failed",
                reason: "Registry metadata lookup failed; retry or use an offline catalog.",
            }),
            Self::Public {
                allowed_scopes,
                fetch,
            } => {
                let evidence = ctx.provenance(n);
                let allowed = allowed_scopes.iter().any(|entry| {
                    entry == n || n.split_once('/').is_some_and(|(scope, _)| entry == scope)
                });
                if evidence == "implicit_pnpm" && !allowed {
                    return Err(LookupFailure {
                        code: "scope_not_allowed",
                        reason: "pnpm omits registry URLs: explicitly allow this public package or scope in project settings.",
                    });
                }
                if ctx.custom_config || (evidence != "public_npm" && evidence != "implicit_pnpm") {
                    return Err(LookupFailure {
                        code: "registry_provenance",
                        reason: "Public lookup withheld: package origin is private, mixed, custom or unverified.",
                    });
                }
                if n.starts_with('@') && !allowed {
                    return Err(LookupFailure {
                        code: "scope_not_allowed",
                        reason: "Scoped package skipped; authorize this public scope explicitly",
                    });
                }
                fetch(n)
            }
        }
    }
}
fn eligibility(row: &Row, c: &Context, working: bool) -> Option<(&'static str, &'static str)> {
    if working {
        return Some(("working_tree", "Working-tree scan is read-only"));
    }
    if c.ecosystem != "npm"
        || c.extra_lock
        || c.workspaces
        || c.custom_config
        || !c.has_lock
        || !c.lock_version
    {
        return Some((
            "layout_blocked",
            "Unsupported npm project layout/configuration",
        ));
    }
    if !c.lock_match {
        return Some((
            "lock_mismatch",
            "Manifest and lockfile root declarations disagree",
        ));
    }
    if !c.pub_tree {
        return Some((
            "registry_provenance",
            "Lock contains non-public or unverified package entries; preparation blocked",
        ));
    }
    if !npm::WRITABLE.contains(&row.category.as_str()) {
        return Some(("report_only", "Report-only category in alpha"));
    }
    if !row
        .locked
        .as_deref()
        .and_then(npm::strict_version)
        .zip(row.declared.as_str().and_then(npm::range))
        .is_some_and(|(v, r)| r.satisfies(&v))
    {
        return Some((
            "unresolved_lock",
            "Unresolved or inconsistent direct dependency",
        ));
    }
    if row.registry_evidence != "public_npm" {
        return Some((
            "registry_provenance",
            "Package does not have unambiguous public npm lock provenance",
        ));
    }
    if row.name.as_ref().is_none_or(|n| {
        npm::DIRECT
            .iter()
            .filter(|k| deps(&c.m, k).is_some_and(|d| d.contains_key(n)))
            .count()
            != 1
    }) {
        return Some((
            "duplicate_declaration",
            "Multiple direct declarations need explicit group support",
        ));
    }
    None
}
fn set_reason(row: &mut Row, code: &str, reason: &str) {
    row.reason_code = Some(code.into());
    row.reason = Some(reason.into());
}
fn enrich(
    mut row: Row,
    c: &Context,
    working: bool,
    catalog: &BTreeMap<String, LookupResult>,
) -> Row {
    let blocked = eligibility(&row, c, working);
    if let Some((code, reason)) = blocked {
        set_reason(&mut row, code, reason);
    }
    let latest_tag = c.pnpm.is_some() && row.declared.as_str() == Some("latest");
    let parsed = row
        .declared
        .as_str()
        .and_then(npm::range)
        .or_else(|| latest_tag.then(|| npm::range("*")).flatten());
    row.range = parsed.as_ref().map(ToString::to_string);
    if row.name.as_deref().is_none_or(|n| !npm::package_name(n)) || parsed.is_none() {
        row.status = "unsupported".into();
        set_reason(
            &mut row,
            "unsupported_spec",
            "Non-registry spec or unsupported range (alias, URL, workspace or reference)",
        );
        return row;
    }
    let Some(locked) = row.locked.as_deref().and_then(npm::strict_version) else {
        let reason = if row.category == "overrides" {
            "Override resolution ambiguous or absent; report-only"
        } else {
            "No single resolved lockfile version"
        };
        set_reason(&mut row, "unresolved_lock", reason);
        return row;
    };
    let Some(lookup) = row.name.as_ref().and_then(|n| catalog.get(n)) else {
        row.status = "lookup_failed".into();
        set_reason(
            &mut row,
            "metadata_failed",
            "Registry lookup was not permitted",
        );
        return row;
    };
    let meta = match lookup {
        Ok(m) => m,
        Err(e) => {
            row.status = "lookup_failed".into();
            set_reason(&mut row, e.code, e.reason);
            return row;
        }
    };
    let versions: Vec<_> = meta
        .versions
        .iter()
        .filter_map(|s| npm::stable(s).map(|v| (s, v)))
        .collect();
    let latest = meta
        .latest
        .as_ref()
        .filter(|s| versions.iter().any(|(v, _)| v == s));
    let wanted = if latest_tag {
        latest
    } else {
        parsed.as_ref().and_then(|r| {
            versions
                .iter()
                .filter(|(_, v)| r.satisfies(v))
                .max_by(|a, b| a.1.cmp(&b.1))
                .map(|(s, _)| *s)
        })
    };
    let greater = |s: &&String| npm::stable(s).is_some_and(|v| v > locked);
    let target = wanted.filter(greater).or_else(|| latest.filter(greater));
    let latest_update = latest.filter(greater);
    let complete = latest.is_some()
        && row
            .locked
            .as_ref()
            .is_some_and(|s| versions.iter().any(|(v, _)| v == &s));
    row.latest = latest.cloned();
    row.wanted = wanted.cloned();
    row.recommended = target.cloned();
    row.update_type = target.and_then(|s| npm::stable(s)).map(|new| {
        if new.major != locked.major {
            "major"
        } else if new.minor != locked.minor {
            "minor"
        } else if new.patch != locked.patch {
            "patch"
        } else {
            "release"
        }
        .into()
    });
    row.status = if !complete {
        "unknown"
    } else if target.is_some() {
        "update_available"
    } else {
        "up_to_date"
    }
    .into();
    let mut allowed = Vec::new();
    if complete {
        for s in [wanted.filter(greater), latest_update]
            .into_iter()
            .flatten()
        {
            if !allowed.contains(s) {
                allowed.push(s.clone());
            }
        }
    }
    row.actionable = !allowed.is_empty() && blocked.is_none();
    row.allowed_targets = if c.alternate.is_some() {
        None
    } else {
        Some(allowed)
    };
    if blocked.is_none() && !complete {
        set_reason(
            &mut row,
            "metadata_incomplete",
            "Current release or stable latest tag absent from version metadata; rescan.",
        );
    }
    row.registry_source = Some(
        meta.source
            .clone()
            .unwrap_or_else(|| "configured lookup".into()),
    );
    row
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Counts {
    pub total: usize,
    pub updates: usize,
    pub actionable: usize,
    pub unchecked: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    pub mode: String,
    pub registry: String,
    pub allowed_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<crate::project::Binding>,
    pub scope: Scope,
    pub framework: String,
    pub ecosystem: String,
    pub source_digests: Digests,
    pub warnings: Vec<String>,
    pub rows: Vec<Row>,
    pub summary: Counts,
    #[serde(default = "root_node_default", skip_serializing_if = "omit_root_node")]
    pub root_node: bool,
    #[serde(default, skip_serializing_if = "omit_false")]
    pub root_coverage_incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub composer_reports: Vec<composer::Report>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nuget_reports: Vec<composer::Report>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_npm_reports: Vec<NestedNpmReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NestedNpmReport {
    pub root: String,
    pub framework: String,
    pub ecosystem: String,
    pub source_digests: Option<Digests>,
    pub warnings: Vec<String>,
    pub rows: Vec<Row>,
    pub summary: Counts,
    pub complete: bool,
}
fn root_node_default() -> bool {
    true
}
fn omit_false(value: &bool) -> bool {
    !*value
}
fn omit_root_node(value: &bool) -> bool {
    *value
}

impl Report {
    pub fn root_complete(&self) -> bool {
        self.root_node && !self.root_coverage_incomplete && self.summary.unchecked == 0
    }
    pub fn complete(&self) -> bool {
        (!self.root_node || self.root_complete())
            && self.nested_npm_reports.iter().all(|g| g.complete)
            && self.composer_reports.iter().all(|g| g.complete)
            && self.nuget_reports.iter().all(|g| g.complete)
            && self.coverage_warnings.is_empty()
    }
    pub fn aggregate_counts(&self) -> Counts {
        let mut summary = self.summary.clone();
        for counts in self
            .nested_npm_reports
            .iter()
            .map(|g| &g.summary)
            .chain(self.composer_reports.iter().map(|g| &g.summary))
            .chain(self.nuget_reports.iter().map(|g| &g.summary))
        {
            summary.total += counts.total;
            summary.updates += counts.updates;
            summary.unchecked += counts.unchecked;
            // Only root npm is eligible for the existing approval pipeline.
        }
        summary
    }
}
fn summarize_rows(rows: &[Row]) -> Counts {
    Counts {
        total: rows.len(),
        updates: rows
            .iter()
            .filter(|r| r.status == "update_available")
            .count(),
        actionable: rows.iter().filter(|r| r.actionable).count(),
        unchecked: rows
            .iter()
            .filter(|r| {
                matches!(
                    r.status.as_str(),
                    "lookup_failed" | "unknown" | "unsupported"
                )
            })
            .count(),
    }
}
fn scan_context(
    ctx: &Context,
    working: bool,
    lookup: &Lookup<'_>,
    max_rows: usize,
    alternate_lookup: &Lookup<'_>,
) -> Result<Vec<Row>> {
    let rows = rows(ctx)?;
    if rows.len() > max_rows {
        return Err("Aggregate nested Node row limit exceeded".into());
    }
    let names: BTreeSet<_> = rows
        .iter()
        .filter(|r| {
            r.locked.is_some()
                && (r.declared.as_str().and_then(npm::range).is_some()
                    || (ctx.pnpm.is_some() && r.declared.as_str() == Some("latest")))
        })
        .filter_map(|r| r.name.as_ref().filter(|n| npm::package_name(n)))
        .cloned()
        .collect();
    let cache = names
        .into_iter()
        .map(|n| {
            let m = if matches!(ctx.ecosystem.as_str(), "yarn" | "bun") {
                alternate_lookup.fetch_alternate(ctx, &n)
            } else {
                lookup.fetch(ctx, &n)
            };
            (n, m)
        })
        .collect();
    Ok(rows
        .into_iter()
        .map(|r| enrich(r, ctx, working, &cache))
        .collect())
}
fn sanitize_report_only_row(row: &mut Row) {
    // Preserve good local names and stable IDs; never echo malformed URL-like
    // names/specs or unbounded override paths in new report-only groups.
    let unsafe_name = row.name.as_deref().is_some_and(|n| !npm::package_name(n));
    if unsafe_name
        || row.id.len() > 512
        || row.id.contains("://")
        || row.id.chars().any(char::is_control)
    {
        row.id = format!("read-only:{}", hash(row.id.as_bytes()));
    }
    if unsafe_name {
        row.name = None;
    }
    if row
        .declared
        .as_str()
        .is_none_or(|v| v.len() > 512 || v.contains("://") || v.chars().any(char::is_control))
    {
        row.declared = Value::Null;
    }
    if row.override_path.as_ref().is_some_and(|p| {
        p.iter()
            .any(|s| s.len() > 160 || s.contains("://") || s.chars().any(char::is_control))
    }) {
        row.override_path = None;
    }
    if let Some(v) = &mut row.observed_versions {
        v.truncate(32);
    }
    row.actionable = false;
    row.allowed_targets = None;
}
fn scan_nested(
    scope: &Scope,
    working: bool,
    tree: &repository::ManifestTree,
    lookup: &Lookup<'_>,
    yarn_lookup: &Lookup<'_>,
    bun_lookup: &Lookup<'_>,
) -> Vec<NestedNpmReport> {
    let mut remaining_bytes = repository::MANIFEST_SCAN_BYTES;
    let mut remaining_rows = 1000;
    let mut reports = vec![];
    for root in tree.npm_roots.iter().filter(|r| r.as_str() != ".") {
        let mut digest = None;
        let result = (|| -> Result<NestedNpmReport> {
            let ctx = Context::load_nested(scope, working, tree, root, &mut remaining_bytes)?;
            digest = Some(ctx.digests.clone());
            let alternate_lookup = if ctx.ecosystem == "bun" {
                bun_lookup
            } else {
                yarn_lookup
            };
            let mut rows = scan_context(&ctx, working, lookup, remaining_rows, alternate_lookup)?;
            remaining_rows -= rows.len();
            for row in &mut rows {
                sanitize_report_only_row(row);
                row.id = format!("nested-node:{root}:{}", row.id);
                if row.status == "update_available" {
                    set_reason(
                        row,
                        "nested_report_only",
                        "Nested Node dependency: report-only; root npm changes cannot affect this project.",
                    );
                }
            }
            let summary = summarize_rows(&rows);
            let framework = ctx.framework().to_owned();
            let mut warnings = ctx.warnings;
            warnings.push("Nested Node manifest: report-only. Shared workspace lock/importer resolution is not supported.".into());
            if summary.unchecked > 0 {
                warnings.push(
                    "Nested Node check is incomplete; unchecked packages are not assumed current."
                        .into(),
                );
            }
            let complete = summary.unchecked == 0
                && !ctx.nested_lookup_blocked
                && !(matches!(ctx.ecosystem.as_str(), "yarn" | "bun") && ctx.custom_config);
            Ok(NestedNpmReport {
                root: root.clone(),
                framework,
                ecosystem: ctx.ecosystem,
                source_digests: Some(ctx.digests),
                warnings,
                rows,
                complete,
                summary,
            })
        })();
        reports.push(result.unwrap_or_else(|_|{
            // Preserve an actual manifest digest even when parsing failed.
            let fallback=tree.read(scope,&repository::manifest_path(root,"package.json"),working,&mut remaining_bytes)
                .ok().flatten().map(|b|Digests{manifest:hash(&b),lock:None});
            NestedNpmReport{root:root.clone(),framework:"Node.js".into(),ecosystem:"unknown".into(),source_digests:digest.or(fallback),
                warnings:vec!["Nested Node snapshot is missing, malformed, unsafe or exceeds scan limits; check unavailable.".into()],
                rows:vec![],summary:summarize_rows(&[]),complete:false}
        }));
    }
    reports
}
pub fn scan(repo: &Path, branch: &str, working: bool, lookup: Lookup<'_>) -> Result<Report> {
    scan_mixed(
        repo,
        branch,
        working,
        lookup,
        composer::Lookup::None,
        Lookup::None,
    )
}
/// Explicitly independent lookup permissions for root Node, Composer, and
/// nested Node. Never pass root permission to a new ecosystem implicitly.
pub fn scan_mixed(
    repo: &Path,
    branch: &str,
    working: bool,
    lookup: Lookup<'_>,
    composer_lookup: composer::Lookup<'_>,
    nested_lookup: Lookup<'_>,
) -> Result<Report> {
    scan_mixed_with_alternate(
        repo,
        branch,
        working,
        lookup,
        composer_lookup,
        nested_lookup,
        Lookup::None,
    )
}
/// Independently opted-in Yarn/Bun names. Existing npm permission never applies.
pub fn scan_mixed_with_alternate(
    repo: &Path,
    branch: &str,
    working: bool,
    lookup: Lookup<'_>,
    composer_lookup: composer::Lookup<'_>,
    nested_lookup: Lookup<'_>,
    alternate_lookup: Lookup<'_>,
) -> Result<Report> {
    scan_with_lookups(
        repo,
        branch,
        working,
        ScanLookups {
            root: lookup,
            composer: composer_lookup,
            nested: nested_lookup,
            yarn: alternate_lookup,
            bun: alternate_lookup,
            nuget: crate::nuget::Lookup::None,
        },
    )
}
pub fn scan_mixed_nuget(
    repo: &Path,
    branch: &str,
    working: bool,
    lookup: Lookup<'_>,
    composer_lookup: composer::Lookup<'_>,
    nested_lookup: Lookup<'_>,
    nuget_lookup: crate::nuget::Lookup<'_>,
) -> Result<Report> {
    scan_with_lookups(
        repo,
        branch,
        working,
        ScanLookups {
            root: lookup,
            composer: composer_lookup,
            nested: nested_lookup,
            yarn: Lookup::None,
            bun: Lookup::None,
            nuget: nuget_lookup,
        },
    )
}
/// Production callers supply one independent lookup permission per adapter.
pub struct ScanLookups<'a> {
    pub root: Lookup<'a>,
    pub composer: composer::Lookup<'a>,
    pub nested: Lookup<'a>,
    pub yarn: Lookup<'a>,
    pub bun: Lookup<'a>,
    pub nuget: crate::nuget::Lookup<'a>,
}
pub fn scan_with_lookups(
    repo: &Path,
    branch: &str,
    working: bool,
    lookups: ScanLookups<'_>,
) -> Result<Report> {
    let ScanLookups {
        root: lookup,
        composer: composer_lookup,
        nested: nested_lookup,
        yarn: yarn_lookup,
        bun: bun_lookup,
        nuget: nuget_lookup,
    } = lookups;
    let scope = repository::scope(repo, branch)?;
    let tree = repository::ManifestTree::discover(&scope, working)?;
    let mut coverage_warnings = tree.warnings.clone();
    let root_manifest = repository::snapshot_has(&scope, "package.json", working)?;
    let root_result = if root_manifest {
        Some(Context::load(&scope, working).and_then(|ctx| {
            let alternate_lookup = if ctx.ecosystem == "bun" {
                &bun_lookup
            } else {
                &yarn_lookup
            };
            scan_context(&ctx, working, &lookup, 1000, alternate_lookup).map(|rows| (ctx, rows))
        }))
    } else {
        None
    };
    let composer_reports =
        composer::scan_with_tree(&scope, working, composer_lookup, &tree)?.reports;
    let nuget_reports = crate::nuget::scan_with_tree(&scope, working, nuget_lookup, &tree);
    let nested_npm_reports = scan_nested(
        &scope,
        working,
        &tree,
        &nested_lookup,
        &yarn_lookup,
        &bun_lookup,
    );
    let root_coverage_incomplete = root_result
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .is_some_and(|(ctx, _)| {
            matches!(ctx.ecosystem.as_str(), "yarn" | "bun")
                && (ctx.alternate.is_none() || ctx.custom_config || ctx.workspaces)
        });
    let (root_node, framework, ecosystem, source_digests, mut warnings, mut rows) =
        match root_result {
            Some(Ok((ctx, rows))) => (
                true,
                ctx.framework().to_owned(),
                ctx.ecosystem,
                ctx.digests,
                ctx.warnings,
                rows,
            ),
            bad => {
                if composer_reports.is_empty()
                    && nested_npm_reports.is_empty()
                    && nuget_reports.is_empty()
                {
                    return Err(match bad {
                        Some(Err(e)) => e,
                        _ => "No supported Node, Composer or NuGet manifest on selected snapshot"
                            .into(),
                    });
                }
                if matches!(bad, Some(Err(_))) {
                    coverage_warnings.push("Root Node manifest or lock could not be checked; other ecosystem groups are still available.".into());
                }
                let composer = composer_reports
                    .iter()
                    .find_map(|g| g.source_digests.clone().map(|d| (g.framework.clone(), d)));
                let nested = nested_npm_reports
                    .iter()
                    .find_map(|g| g.source_digests.clone().map(|d| (g.framework.clone(), d)));
                let nuget = nuget_reports
                    .iter()
                    .find_map(|g| g.source_digests.clone().map(|d| (g.framework.clone(), d)));
                let (framework, digest) = composer
                    .or(nested)
                    .or(nuget)
                    .ok_or("No safely readable supported manifest in selected snapshot")?;
                let ecosystem = if [
                    !composer_reports.is_empty(),
                    !nested_npm_reports.is_empty(),
                    !nuget_reports.is_empty(),
                ]
                .into_iter()
                .filter(|x| *x)
                .count()
                    > 1
                {
                    "mixed"
                } else if !composer_reports.is_empty() {
                    "composer"
                } else if !nested_npm_reports.is_empty() {
                    "nested-node"
                } else {
                    "nuget"
                };
                (false,framework,ecosystem.into(),digest,vec!["No usable root Node report; ecosystem groups below are separately reported and read-only.".into()],vec![])
            }
        };
    if matches!(ecosystem.as_str(), "yarn" | "bun") {
        for row in &mut rows {
            sanitize_report_only_row(row);
        }
    }
    let root_lookup = match ecosystem.as_str() {
        "yarn" => &yarn_lookup,
        "bun" => &bun_lookup,
        _ => &lookup,
    };
    let summary = summarize_rows(&rows);
    if root_coverage_incomplete {
        warnings.push("Root alternate manager lock/configuration is unsupported or ambiguous; coverage is incomplete even with no dependency rows.".into());
    }
    if summary.unchecked > 0 {
        warnings.push("Scan incomplete: some packages were unresolved, unsupported or not checked; do not infer all are current.".into());
    }
    Ok(Report {
        mode: if working { "working-tree" } else { "committed" }.into(),
        registry: match (&ecosystem[..], root_lookup) {
            ("yarn", Lookup::Public { .. }) => "public-yarn",
            ("bun", Lookup::Public { .. }) => "public-bun",
            _ => root_lookup.registry(),
        }
        .into(),
        allowed_scopes: match root_lookup {
            Lookup::Public { allowed_scopes, .. } => allowed_scopes.to_vec(),
            _ => vec![],
        },
        project: None,
        scope,
        framework,
        ecosystem,
        source_digests,
        warnings,
        rows,
        summary,
        root_node,
        root_coverage_incomplete,
        composer_reports,
        nuget_reports,
        nested_npm_reports,
        coverage_warnings,
    })
}

/// Recheck committed scope and every planned package against its original lock
/// and registry provenance. This check does not require or disclose network names.
pub(crate) fn verify_plan_snapshot(
    scope: &Scope,
    digests: &Digests,
    changes: &[crate::approval::Change],
) -> Result<()> {
    let current = repository::scope(&scope.repo, &scope.branch)?;
    if current.commit != scope.commit || current.reference != scope.reference {
        return Err("Selected branch moved since scan; rescan and reapprove".into());
    }
    let ctx = Context::load(&current, false)?;
    if &ctx.digests != digests {
        return Err("Source manifest/lock changed; rescan".into());
    }
    let current_rows = rows(&ctx)?;
    for change in changes {
        let row = current_rows
            .iter()
            .find(|r| r.id == change.id)
            .ok_or("Plan row no longer exists")?;
        if eligibility(row, &ctx, false).is_some()
            || row.name.as_deref() != Some(change.name.as_str())
            || row.category != change.category
            || row.locked.as_deref() != Some(change.from.as_str())
            || row.declared.as_str() != Some(change.declared.as_str())
        {
            return Err("Plan rows no longer match source".into());
        }
    }
    Ok(())
}

/// Inputs for approved public npm preparation. Read only the verified immutable
/// commit, never package-manager configuration or mutable customer working files.
pub(crate) struct PreparationInput {
    pub manifest: Value,
    pub lock: Value,
    pub lock_bytes: Vec<u8>,
}
pub(crate) fn preparation_input(plan: &crate::approval::Plan) -> Result<PreparationInput> {
    if plan.registry != "public-npm" {
        return Err("Preparation requires a real explicitly authorized public npm scan, not fixture or offline data".into());
    }
    verify_plan_snapshot(&plan.scope, &plan.source_digests, &plan.changes)?;
    let ctx = Context::load(&plan.scope, false)?;
    let scoped_allowed = |n: &str| {
        !n.starts_with('@')
            || plan
                .allowed_scopes
                .iter()
                .any(|s| s == n || n.split_once('/').is_some_and(|(scope, _)| s == scope))
    };
    for r in rows(&ctx)? {
        let name = r.name.as_deref().ok_or("Invalid dependency name")?;
        if !npm::package_name(name)
            || r.declared.as_str().and_then(npm::range).is_none()
            || !scoped_allowed(name)
        {
            return Err(
                "Non-public, non-registry or unauthorized scoped dependency or override".into(),
            );
        }
    }
    if ["bundleDependencies", "bundledDependencies"]
        .iter()
        .any(|name| truthy(ctx.m.get(name)))
    {
        return Err("Bundled dependencies unsupported in alpha".into());
    }
    if !ctx.pub_tree || !ctx.lock_match || !ctx.lock_version {
        return Err("Unsupported or unverified public lock".into());
    }
    let lock_bytes = repository::snapshot_file(&plan.scope, "package-lock.json", false)?
        .ok_or("Missing committed npm lock")?;
    if plan.source_digests.lock.as_deref() != Some(hash(&lock_bytes).as_str()) {
        return Err("Committed lock digest changed".into());
    }
    Ok(PreparationInput {
        manifest: ctx.m,
        lock: ctx.l,
        lock_bytes,
    })
}
pub(crate) fn verify_resolved_lock(
    input: &PreparationInput,
    expected: &Value,
    after_manifest: &Value,
    after_lock: &Value,
    changes: &[crate::approval::Change],
) -> Result<Vec<crate::resolution::LockDelta>> {
    if expected != after_manifest {
        return Err("npm modified manifest beyond exact approved changes".into());
    }
    if !matches!(
        after_lock.get("lockfileVersion").and_then(Value::as_u64),
        Some(2 | 3)
    ) || !locked_match(after_manifest, after_lock)
    {
        return Err("Prepared lockfile root does not match approved manifest".into());
    }
    let before = input
        .lock
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("Missing original npm lock packages")?;
    let after = after_lock
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("Missing prepared npm lock packages")?;
    for (path, meta) in after {
        if path.is_empty() {
            continue;
        }
        if npm::lock_name(path).is_none_or(|n| npm::evidence(meta, &n) != "public_npm")
            || meta
                .get("version")
                .and_then(Value::as_str)
                .and_then(npm::strict_version)
                .is_none()
        {
            return Err("Unsupported or unverified prepared public npm lock entry".into());
        }
    }
    for category in npm::DIRECT {
        if let Some(deps) = deps(&input.manifest, category) {
            for name in deps.keys() {
                let old = npm::locked(&input.lock, name);
                let next = npm::locked(after_lock, name);
                match changes
                    .iter()
                    .find(|x| x.category == category && x.name == *name)
                {
                    Some(change) if next.as_deref() != Some(change.target.as_str()) => {
                        return Err("Lock did not resolve approved target".into());
                    }
                    None if old != next => {
                        return Err("Unapproved direct dependency resolution changed".into());
                    }
                    _ => {}
                }
            }
        }
    }
    let keys: BTreeSet<_> = before
        .keys()
        .chain(after.keys())
        .filter(|p| !p.is_empty())
        .collect();
    let mut delta = Vec::new();
    for path in keys {
        let l = before.get(path);
        let r = after.get(path);
        if l == r {
            continue;
        }
        let version = |v: Option<&Value>| {
            v.and_then(|v| v.get("version"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let old = version(l);
        let new = version(r);
        let metadata_changed = l.is_some() && r.is_some() && old == new;
        delta.push(crate::resolution::LockDelta {
            path: path.clone(),
            before: old,
            after: new,
            metadata_changed,
        });
    }
    Ok(delta)
}
