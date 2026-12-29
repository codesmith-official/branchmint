//! Explicit authenticated local npm version lookup. No scheduler/MCP path.
use crate::{
    Result,
    approval::{self, StoredScan},
    local_npm_config::{Config, Profile},
    local_npm_verify, npm, project, repository, scan,
    state::{self, Store},
    upgrade_pnpm::strict_json,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const REVIEW_PHRASE: &str = "REVIEW LOCAL NPM VERSIONS";
const DIRTY_REVIEW_PHRASE: &str = "REVIEW COMMITTED NPM DIRTY VERSIONS";
const CLEAN_CHECK_PREFIX: &str = "CHECK LOCAL NPM VERSIONS";
const DIRTY_CHECK_PREFIX: &str = "CHECK COMMITTED NPM DIRTY VERSIONS";
fn omit_false(v: &bool) -> bool {
    !*v
}
fn check_phrase(dirty: bool, prefix: &str) -> String {
    format!(
        "{} {prefix}",
        if dirty {
            DIRTY_CHECK_PREFIX
        } else {
            CLEAN_CHECK_PREFIX
        }
    )
}
fn review_mode(confirmation: &str) -> Result<bool> {
    match confirmation {
        REVIEW_PHRASE => Ok(false),
        DIRTY_REVIEW_PHRASE => Ok(true),
        _ => Err("Local version lookup review confirmation missing".into()),
    }
}

const TTL_MS: u64 = 15 * 60 * 1000;
const MAX_ROWS: usize = 20;
const MAX_VERSIONS: usize = 20;
const MAX_VERSION_JSON: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupRow {
    pub id: String,
    pub name: String,
    pub locked: String,
    pub declared: String,
    pub category: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupResultRow {
    pub id: String,
    pub locked: String,
    pub versions: Vec<String>,
    pub recommended: Option<String>,
    pub status: String,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub lookup_id: String,
    pub profile: Profile,
    pub rows: Vec<LookupRow>,
    pub confirmation: String,
    #[serde(skip_serializing_if = "omit_false")]
    pub committed_dirty_lookup: bool,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    pub lookup_id: String,
    pub rows: Vec<LookupResultRow>,
    #[serde(skip_serializing_if = "omit_false")]
    pub committed_dirty_lookup: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    scan_id: String,
    project: project::Binding,
    scope: repository::Scope,
    source_digests: scan::Digests,
    profile: Profile,
    rows: Vec<LookupRow>,
    created_at_ms: u64,
    nonce: String,
    #[serde(default, skip_serializing_if = "omit_false")]
    committed_dirty_lookup: bool,
}

/// Bounded npm view JSON output; no raw subprocess data reaches the UI.
/// Ignore valid prereleases, reject malformed/duplicate/truncated values.
pub fn parse_versions(
    bytes: &[u8],
    locked: &str,
    declared: &str,
) -> Result<(Vec<String>, Option<String>)> {
    let invalid = || "Invalid or oversized npm version response";
    if bytes.is_empty() || bytes.len() > MAX_VERSION_JSON {
        return Err(invalid().into());
    }
    let value = strict_json(bytes).map_err(|_| invalid())?;
    let values = match value {
        Value::Array(values) => values,
        Value::String(value) => vec![Value::String(value)],
        _ => return Err(invalid().into()),
    };
    if values.is_empty() || values.len() > 20_000 {
        return Err(invalid().into());
    }
    let source = npm::stable(locked)
        .filter(|v| v.to_string() == locked)
        .ok_or("Invalid locked stable version")?;
    let range = npm::range(declared)
        .filter(|r| r.satisfies(&source))
        .ok_or("Invalid locked declaration")?;
    let mut seen = BTreeSet::new();
    let mut newer = Vec::new();
    for value in values {
        let text = value.as_str().ok_or_else(invalid)?;
        let version = npm::strict_version(text)
            .filter(|v| v.to_string() == text)
            .ok_or_else(invalid)?;
        if !seen.insert(text.to_owned()) {
            return Err(invalid().into());
        }
        if !version.is_prerelease()
            && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && version > source
        {
            newer.push((version, text.to_owned()));
        }
    }
    newer.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let recommended = newer
        .iter()
        .find(|(v, _)| range.satisfies(v))
        .or_else(|| newer.first())
        .map(|(_, s)| s.clone());
    let mut versions = newer
        .into_iter()
        .take(MAX_VERSIONS)
        .map(|(_, s)| s)
        .collect::<Vec<_>>();
    // Retain the best in-range choice even when 20 much newer major releases
    // would otherwise hide it. It remains last in descending version order.
    if let Some(recommended) = recommended.as_ref()
        && !versions.contains(recommended)
    {
        versions.pop();
        versions.push(recommended.clone());
    }
    Ok((versions, recommended))
}

fn latest(
    store: &Store,
    project_id: &str,
    branch: &str,
    scan_id: &str,
    committed_dirty_lookup: bool,
) -> Result<StoredScan> {
    // Explicit committed-dirty reports live outside the ordinary report cache.
    // The signed marker and selected registered binding are mandatory. Never
    // infer this mode merely from dirty Git state or accept a normal scan.
    let stored = if committed_dirty_lookup {
        let s: StoredScan = store.get(state::SCANS, scan_id)?;
        let (binding, p, selected) = project::select(store, project_id, Some(branch))?;
        if !s.local_npm_preview_scan
            || !s.report.scope.dirty
            || s.report.project.as_ref() != Some(&binding)
            || s.report.scope.repo != p.repo
            || s.report.scope.branch != selected
            || !approval::local_availability(store, &s, false).can_prepare_dirty_apply
        {
            return Err(
                "Fresh explicit committed npm dirty report required for version lookup".into(),
            );
        }
        project::verify_binding(
            store,
            s.report.project.as_ref(),
            &s.report.scope.repo,
            branch,
            &s.report.registry,
            &s.report.allowed_scopes,
        )?;
        // The same helper enforces checked-out HEAD/ref, tracked canonical pair,
        // conflicting lockfiles and staged/working package/config changes.
        approval::preview_scope(&s.report.scope)?;
        s
    } else {
        let latest = project::latest_report(store, project_id, Some(branch))?
            .ok_or("Latest report required")?;
        if latest.scan_id != scan_id
            || latest.stale
            || latest.working_tree_dirty
            || latest.stored.report.scope.dirty
            || latest.stored.local_npm_preview_scan
            || repository::scope(&latest.stored.report.scope.repo, branch)?
                != latest.stored.report.scope
            || project::local_preview_requires_new_scan(store, &latest.stored)?
        {
            return Err(
                "Fresh clean registered root npm report required for local version lookup".into(),
            );
        }
        latest.stored
    };
    let r = &stored.report;
    if r.scope.branch != branch
        || r.scope.checked_out.as_deref() != Some(branch)
        || r.project.as_ref().is_none_or(|p| p.id != project_id)
        || r.mode != "committed"
        || r.ecosystem != "npm"
        || !r.root_node
        || r.root_coverage_incomplete
        || !r.coverage_warnings.is_empty()
        || r.rows.len() > 1000
        || r.rows.iter().map(|r| &r.id).collect::<BTreeSet<_>>().len() != r.rows.len()
    {
        return Err(
            "Fresh exact registered root npm report required for local version lookup".into(),
        );
    }
    Ok(stored)
}
fn selected(stored: &StoredScan, row_ids: &[String]) -> Result<Vec<LookupRow>> {
    if row_ids.is_empty() || row_ids.len() > MAX_ROWS {
        return Err("Select 1-20 exact direct npm rows".into());
    }
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut rows = Vec::new();
    for id in row_ids {
        if !seen.insert(id) {
            return Err("Duplicate lookup selection".into());
        }
        let row = stored
            .report
            .rows
            .iter()
            .find(|r| r.id == *id)
            .ok_or("Lookup selection not in scan")?;
        let name = row
            .name
            .as_deref()
            .filter(|n| npm::package_name(n))
            .ok_or("Invalid package identity")?;
        let locked = row.locked.as_deref().ok_or("Unresolved locked version")?;
        let declared = row.declared.as_str().ok_or("Invalid package declaration")?;
        if !names.insert(name)
            || row.id != format!("{}:{name}", row.category)
            || !npm::WRITABLE.contains(&row.category.as_str())
            || !npm::stable(locked)
                .filter(|v| v.to_string() == locked)
                .zip(npm::range(declared))
                .is_some_and(|(v, r)| r.satisfies(&v))
        {
            return Err("Unsupported direct package lookup selection".into());
        }
        rows.push(LookupRow {
            id: id.clone(),
            name: name.into(),
            locked: locked.into(),
            declared: declared.into(),
            category: row.category.clone(),
        });
    }
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}
fn source(stored: &StoredScan, profile: &Profile, rows: &[LookupRow]) -> Result<Vec<u8>> {
    let r = &stored.report;
    let (m, l) = if stored.local_npm_preview_scan {
        approval::preview_scope(&r.scope)?
    } else {
        for file in [
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "bun.lockb",
            "pnpm-workspace.yaml",
        ] {
            if repository::snapshot_has(&r.scope, file, false)? {
                return Err("Competing or workspace lockfiles are unsupported".into());
            }
        }
        let m = repository::snapshot_file(&r.scope, "package.json", false)?
            .ok_or("Missing committed manifest")?;
        let l = repository::snapshot_file(&r.scope, "package-lock.json", false)?
            .ok_or("Missing committed npm lock")?;
        (m, l)
    };
    if scan::hash(&m) != r.source_digests.manifest
        || r.source_digests.lock.as_deref() != Some(scan::hash(&l).as_str())
    {
        return Err("Selected manifest or lock changed; rescan".into());
    }
    local_npm_verify::verify_lookup_source(&m, &l, &profile.origins()?)?;
    local_npm_verify::verify_origin_mapping(
        &l,
        &profile.default_registry,
        &profile.scoped_registries,
    )?;
    let manifest = strict_json(&m)?;
    let lock = strict_json(&l)?;
    for row in rows {
        if manifest
            .get(&row.category)
            .and_then(|m| m.get(&row.name))
            .and_then(Value::as_str)
            != Some(row.declared.as_str())
            || npm::locked(&lock, &row.name).as_deref() != Some(row.locked.as_str())
        {
            return Err("Lookup selection differs from committed package declaration".into());
        }
    }
    Ok(m)
}
fn review_locked(
    store: &Store,
    stored: StoredScan,
    scan_id: &str,
    row_ids: &[String],
    profile: Profile,
    now: u64,
    committed_dirty_lookup: bool,
) -> Result<Review> {
    if stored.local_npm_preview_scan != committed_dirty_lookup {
        return Err("Lookup mode differs from signed report".into());
    }
    let rows = selected(&stored, row_ids)?;
    source(&stored, &profile, &rows)?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "Secure random generator failed")?;
    let intent = Intent {
        scan_id: scan_id.into(),
        project: stored
            .report
            .project
            .ok_or("Registered project report required")?,
        scope: stored.report.scope,
        source_digests: stored.report.source_digests,
        profile: profile.clone(),
        rows: rows.clone(),
        created_at_ms: now,
        nonce: nonce.iter().map(|b| format!("{b:02x}")).collect(),
        committed_dirty_lookup,
    };
    let lookup_id = store.put(state::LOCAL_NPM_LOOKUPS, &intent)?;
    Ok(Review {
        confirmation: check_phrase(committed_dirty_lookup, &lookup_id[..12]),
        lookup_id,
        profile,
        rows,
        committed_dirty_lookup,
    })
}
/// Local review only. Reads reviewed local routing/runtime; performs no registry request.
pub fn review(
    store: &Store,
    project_id: &str,
    branch: &str,
    scan_id: &str,
    row_ids: &[String],
    confirmation: &str,
) -> Result<Review> {
    let committed_dirty_lookup = review_mode(confirmation)?;
    let _lease = store.operation_lease("projects", project_id)?;
    let stored = latest(store, project_id, branch, scan_id, committed_dirty_lookup)?;
    let _worktree = if committed_dirty_lookup {
        let lock = crate::transaction::lock_worktree(store, &stored.report.scope.repo)?;
        crate::transaction::ensure_worktree_clear(store, &stored.report.scope.repo)?;
        Some(lock)
    } else {
        None
    };
    // Fail invalid selections before inspecting credentials or runtime.
    selected(&stored, row_ids)?;
    let config = Config::discover(&stored.report.scope.repo)?;
    review_locked(
        store,
        stored,
        scan_id,
        row_ids,
        config.profile,
        approval::now_ms()?,
        committed_dirty_lookup,
    )
}
fn recheck(store: &Store, intent: &Intent, project_id: &str, branch: &str) -> Result<StoredScan> {
    if intent.project.id != project_id || intent.scope.branch != branch {
        return Err("Lookup belongs to another project or branch".into());
    }
    let stored = latest(
        store,
        project_id,
        branch,
        &intent.scan_id,
        intent.committed_dirty_lookup,
    )?;
    let ids = intent
        .rows
        .iter()
        .map(|row| row.id.clone())
        .collect::<Vec<_>>();
    if stored.report.project.as_ref() != Some(&intent.project)
        || stored.report.scope != intent.scope
        || stored.report.source_digests != intent.source_digests
        || selected(&stored, &ids)? != intent.rows
    {
        return Err("Lookup no longer matches selected report; review again".into());
    }
    Ok(stored)
}
fn validate_rows(rows: &[LookupRow], result: Vec<LookupResultRow>) -> Result<Vec<LookupResultRow>> {
    if rows.len() != result.len() {
        return Err("Local version lookup returned an invalid result".into());
    }
    let mut ordered = result;
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    for (expected, actual) in rows.iter().zip(&ordered) {
        if actual.id != expected.id
            || actual.locked != expected.locked
            || actual.versions.len() > MAX_VERSIONS
        {
            return Err("Local version lookup returned an invalid row".into());
        }
        match actual.status.as_str() {
            "unavailable" if actual.versions.is_empty() && actual.recommended.is_none() => {}
            "checked" => {
                if actual.versions.is_empty() {
                    if actual.recommended.is_some() {
                        return Err("Invalid empty version selection".into());
                    }
                    continue;
                }
                let (versions, recommended) = parse_versions(
                    &serde_json::to_vec(&actual.versions)?,
                    &expected.locked,
                    &expected.declared,
                )?;
                if versions != actual.versions || recommended != actual.recommended {
                    return Err("Invalid exact version choices".into());
                }
            }
            _ => return Err("Unexpected local version lookup status".into()),
        }
    }
    Ok(ordered)
}
fn check_locked(
    store: &Store,
    intent: Intent,
    request: (&str, &str, &str, &str),
    profile: &Profile,
    now: u64,
    run: impl FnOnce(&[u8], &[LookupRow]) -> Result<Vec<LookupResultRow>>,
) -> Result<LookupResult> {
    let (lookup_id, project_id, branch, confirmation) = request;
    let prefix = lookup_id
        .get(..12)
        .ok_or("Invalid local lookup identifier")?;
    if confirmation != check_phrase(intent.committed_dirty_lookup, prefix)
        || now < intent.created_at_ms
        || now - intent.created_at_ms > TTL_MS
    {
        return Err("Local version lookup confirmation missing or expired; review again".into());
    }
    let stored = recheck(store, &intent, project_id, branch)?;
    if &intent.profile != profile {
        return Err("Local npm configuration changed; review again".into());
    }
    let manifest = source(&stored, profile, &intent.rows)?;
    // Preserve the original one-use marker domain for clean historical
    // lookups. Committed-dirty lookup has a distinct signed mode/domain.
    let domain = if intent.committed_dirty_lookup {
        "local-npm-lookup-committed-dirty"
    } else {
        "local-npm-lookup"
    };
    let consumed = scan::hash(format!("{domain}:{lookup_id}").as_bytes());
    // Project lease is held across the CAS and command. A failed command never
    // creates an implicit retry or a second authenticated registry request.
    if store
        .named_get::<String>("checkpoints", &consumed)?
        .is_some()
    {
        return Err("Local lookup already consumed; review again".into());
    }
    store.named_save("checkpoints", &consumed, &lookup_id.to_owned(), None)?;
    let rows = validate_rows(
        &intent.rows,
        run(&manifest, &intent.rows).map_err(|_| "Local npm version lookup unavailable")?,
    )?;
    let checked = recheck(store, &intent, project_id, branch)?;
    if intent.committed_dirty_lookup {
        source(&checked, profile, &intent.rows)?;
    }
    Ok(LookupResult {
        lookup_id: lookup_id.into(),
        rows,
        committed_dirty_lookup: intent.committed_dirty_lookup,
    })
}
/// Approved authenticated lookup; one request per exact signed selection.
pub fn check(
    store: &Store,
    project_id: &str,
    branch: &str,
    lookup_id: &str,
    confirmation: &str,
) -> Result<LookupResult> {
    let _lease = store.operation_lease("projects", project_id)?;
    let intent: Intent = store.get(state::LOCAL_NPM_LOOKUPS, lookup_id)?;
    let prefix = lookup_id
        .get(..12)
        .ok_or("Invalid local lookup identifier")?;
    let now = approval::now_ms()?;
    if confirmation != check_phrase(intent.committed_dirty_lookup, prefix)
        || now < intent.created_at_ms
        || now - intent.created_at_ms > TTL_MS
    {
        return Err("Local version lookup confirmation missing or expired; review again".into());
    }
    let stored = recheck(store, &intent, project_id, branch)?;
    let committed_dirty_lookup = intent.committed_dirty_lookup;
    let _worktree = if committed_dirty_lookup {
        let lock = crate::transaction::lock_worktree(store, &stored.report.scope.repo)?;
        crate::transaction::ensure_worktree_clear(store, &stored.report.scope.repo)?;
        Some(lock)
    } else {
        None
    };
    let config = Config::discover(&stored.report.scope.repo)?;
    let result = check_locked(
        store,
        intent,
        (lookup_id, project_id, branch, confirmation),
        &config.profile,
        approval::now_ms()?,
        |manifest, rows| crate::resolution::local_npm_versions(&config, manifest, rows),
    )?;
    // A changed user/project routing/runtime after the request does not grant
    // a candidate for the new configuration. Never retry the consumed lookup.
    if committed_dirty_lookup
        && Config::discover(&stored.report.scope.repo)?.profile != config.profile
    {
        return Err("Local npm configuration changed; review again".into());
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::{collections::BTreeMap, fs};
    #[test]
    fn version_parser_bounds_and_recommends_compatible_release() {
        let input = (0..=30)
            .rev()
            .map(|major| format!("{major}.1.0"))
            .chain(["1.2.0".into(), "31.0.0-beta.1".into()])
            .collect::<Vec<_>>();
        let (versions, recommended) =
            parse_versions(&serde_json::to_vec(&input).unwrap(), "1.0.0", "^1.0.0").unwrap();
        assert_eq!(versions.len(), 20);
        assert_eq!(versions[0], "30.1.0");
        assert_eq!(recommended.as_deref(), Some("1.2.0"));
        assert_eq!(versions.last().map(String::as_str), Some("1.2.0"));
        assert_eq!(
            parse_versions(br#""2.0.0""#, "1.0.0", "^1").unwrap(),
            (vec!["2.0.0".into()], Some("2.0.0".into()))
        );
        assert_eq!(
            parse_versions(br#"["0.8.0","1.0.0","2.0.0-beta.1"]"#, "1.0.0", "^1").unwrap(),
            (vec![], None)
        );
        for malformed in [
            br#"["1.1.0","1.1.0"]"#.as_slice(),
            br#"["broken"]"#,
            br#"["1.1.0""#,
            br#"{"versions":["1.1.0"]}"#,
            br#"[]"#,
        ] {
            assert!(parse_versions(malformed, "1.0.0", "^1").is_err());
        }
        assert!(parse_versions(&vec![b' '; MAX_VERSION_JSON + 1], "1.0.0", "^1").is_err());
    }
    fn profile() -> Profile {
        Profile {
            default_registry: "https://registry.npmjs.org/".into(),
            scoped_registries: BTreeMap::from([(
                "@fixture".into(),
                "https://registry.example.invalid/".into(),
            )]),
            credential_registries: vec!["https://registry.example.invalid/".into()],
            credential_environment: vec!["NPM_TOKEN_FIXTURE".into()],
            fingerprint: "fixture-config".into(),
            runtime_node: "synthetic-node".into(),
            runtime_cli: "synthetic-npm".into(),
            runtime_fingerprint: "fixture-runtime".into(),
            additional_ca: None,
        }
    }
    #[test]
    fn signed_selection_binds_scope_expiry_config_and_one_time_consumption() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"@fixture/private":"^1.0.0"}});
        let l = json!({"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":m.clone(),"node_modules/@fixture/private":{"version":"1.0.0","resolved":"https://registry.example.invalid/@fixture/private/-/private-1.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([1;64]))}}});
        fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            repo.join("package-lock.json"),
            serde_json::to_vec(&l).unwrap(),
        )
        .unwrap();
        repository::git(&repo, &["add", "."]).unwrap();
        repository::git(&repo, &["commit", "-m", "fixture"]).unwrap();
        let store = Store::new(&root.join("state")).unwrap();
        project::save(
            &store,
            project::Input {
                id: "fixture".into(),
                name: "Fixture".into(),
                repo: repo.clone(),
                default_branch: "main".into(),
                branches: vec!["main".into()],
                public_npm: false,
                allowed_scopes: vec![],
                public_composer_packages: vec![],
                public_yarn_packages: vec![],
                public_bun_packages: vec![],
                public_nuget_packages: vec![],
                public_nested_npm: false,
                notifications: None,
            },
            false,
            "REGISTER PROJECT fixture",
        )
        .unwrap();
        let (scan_id, _) = project::scan_with(&store, "fixture", Some("main"), &|_| {
            panic!("No public lookup permitted")
        })
        .unwrap();
        let row_id = "dependencies:@fixture/private".to_string();
        let stored = latest(&store, "fixture", "main", &scan_id, false).unwrap();
        let p = profile();
        assert!(
            review_locked(
                &store,
                stored.clone(),
                &scan_id,
                &["missing".into()],
                p.clone(),
                100,
                false
            )
            .is_err()
        );
        assert!(
            review_locked(
                &store,
                stored.clone(),
                &scan_id,
                &[row_id.clone(), row_id.clone()],
                p.clone(),
                100,
                false
            )
            .is_err()
        );
        let review = review_locked(
            &store,
            stored,
            &scan_id,
            std::slice::from_ref(&row_id),
            p.clone(),
            100,
            false,
        )
        .unwrap();
        let intent: Intent = store
            .get(state::LOCAL_NPM_LOOKUPS, &review.lookup_id)
            .unwrap();
        assert!(!intent.committed_dirty_lookup);
        assert!(
            !serde_json::to_value(&intent)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("committedDirtyLookup")
        );
        assert!(
            !serde_json::to_value(&review)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("committedDirtyLookup")
        );
        assert_eq!(review.rows[0].name, "@fixture/private");
        assert_eq!(review.rows[0].locked, "1.0.0");
        let no_run = |_: &[u8], _: &[LookupRow]| -> Result<Vec<LookupResultRow>> {
            panic!("No registry command allowed")
        };
        let _lease = store.operation_lease("projects", "fixture").unwrap();
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (&review.lookup_id, "fixture", "main", "wrong"),
                &p,
                100,
                no_run
            )
            .is_err()
        );
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (&review.lookup_id, "fixture", "main", &review.confirmation),
                &p,
                100 + TTL_MS + 1,
                no_run
            )
            .is_err()
        );
        let mut changed = p.clone();
        changed.fingerprint = "changed".into();
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (&review.lookup_id, "fixture", "main", &review.confirmation),
                &changed,
                100,
                no_run
            )
            .is_err()
        );
        let result = check_locked(
            &store,
            intent.clone(),
            (&review.lookup_id, "fixture", "main", &review.confirmation),
            &p,
            100,
            |manifest, rows| {
                assert_eq!(strict_json(manifest).unwrap(), m);
                assert_eq!(rows, review.rows);
                Ok(vec![LookupResultRow {
                    id: row_id.clone(),
                    locked: "1.0.0".into(),
                    versions: vec!["2.0.0".into(), "1.2.0".into()],
                    recommended: Some("1.2.0".into()),
                    status: "checked".into(),
                }])
            },
        )
        .unwrap();
        assert_eq!(result.rows[0].recommended.as_deref(), Some("1.2.0"));
        assert!(
            check_locked(
                &store,
                intent,
                (&review.lookup_id, "fixture", "main", &review.confirmation),
                &p,
                100,
                no_run
            )
            .is_err()
        );
        assert_eq!(
            fs::read(repo.join("package.json")).unwrap(),
            serde_json::to_vec(&m).unwrap()
        );
        assert_eq!(
            fs::read(repo.join("package-lock.json")).unwrap(),
            serde_json::to_vec(&l).unwrap()
        );
    }
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn signed_committed_dirty_lookup_exact_scope_modes_and_one_use() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        let m = json!({"name":"fixture","version":"1.0.0","dependencies":{"@fixture/private":"^1.0.0"}});
        let l = json!({"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":m.clone(),"node_modules/@fixture/private":{"version":"1.0.0","resolved":"https://registry.example.invalid/@fixture/private/-/private-1.0.0.tgz","integrity":format!("sha512-{}",STANDARD.encode([1;64]))}}});
        let mb = serde_json::to_vec(&m).unwrap();
        let lb = serde_json::to_vec(&l).unwrap();
        fs::write(repo.join("package.json"), &mb).unwrap();
        fs::write(repo.join("package-lock.json"), &lb).unwrap();
        fs::write(repo.join("test.js"), b"committed source\n").unwrap();
        repository::git(&repo, &["add", "."]).unwrap();
        repository::git(&repo, &["commit", "-m", "fixture"]).unwrap();
        repository::git(&repo, &["branch", "other"]).unwrap();
        let store = Store::new(&root.join("state")).unwrap();
        project::save(
            &store,
            project::Input {
                id: "fixture".into(),
                name: "Fixture".into(),
                repo: repo.clone(),
                default_branch: "main".into(),
                branches: vec!["main".into(), "other".into()],
                public_npm: false,
                allowed_scopes: vec![],
                public_composer_packages: vec![],
                public_yarn_packages: vec![],
                public_bun_packages: vec![],
                public_nuget_packages: vec![],
                public_nested_npm: false,
                notifications: None,
            },
            false,
            "REGISTER PROJECT fixture",
        )
        .unwrap();
        let (ordinary, _) = project::scan_with(&store, "fixture", Some("main"), &|_| {
            panic!("No public lookup approved")
        })
        .unwrap();
        fs::write(repo.join("test.js"), b"unrelated local work\n").unwrap();
        let preview = project::local_npm_committed_scan(&store, "fixture", "main").unwrap();
        let p = profile();
        let rows = ["dependencies:@fixture/private".into()];
        assert!(!review_mode(REVIEW_PHRASE).unwrap());
        assert!(review_mode(DIRTY_REVIEW_PHRASE).unwrap());
        assert!(review_mode("YES").is_err());
        assert!(latest(&store, "fixture", "main", &ordinary, true).is_err());
        assert!(latest(&store, "fixture", "main", &preview.scan_id, false).is_err());
        assert!(latest(&store, "fixture", "other", &preview.scan_id, true).is_err());
        let signed = latest(&store, "fixture", "main", &preview.scan_id, true).unwrap();
        assert!(signed.local_npm_preview_scan && signed.report.scope.dirty);
        assert!(
            review_locked(
                &store,
                signed.clone(),
                &preview.scan_id,
                &rows,
                p.clone(),
                100,
                false
            )
            .is_err()
        );
        let make_review = || {
            review_locked(
                &store,
                signed.clone(),
                &preview.scan_id,
                &rows,
                p.clone(),
                100,
                true,
            )
            .unwrap()
        };
        let review = make_review();
        let intent: Intent = store
            .get(state::LOCAL_NPM_LOOKUPS, &review.lookup_id)
            .unwrap();
        assert!(intent.committed_dirty_lookup && review.committed_dirty_lookup);
        assert_eq!(
            serde_json::to_value(&intent).unwrap()["committedDirtyLookup"],
            true
        );
        assert_eq!(
            serde_json::to_value(&review).unwrap()["committedDirtyLookup"],
            true
        );
        assert_eq!(
            review.confirmation,
            format!(
                "CHECK COMMITTED NPM DIRTY VERSIONS {}",
                &review.lookup_id[..12]
            )
        );
        let no_run = |_: &[u8], _: &[LookupRow]| -> Result<Vec<LookupResultRow>> {
            panic!("Invalid dirty scope/consent must not query registry")
        };
        let req = (
            &review.lookup_id[..],
            "fixture",
            "main",
            &review.confirmation[..],
        );
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (
                    &review.lookup_id,
                    "fixture",
                    "main",
                    &check_phrase(false, &review.lookup_id[..12])
                ),
                &p,
                100,
                no_run
            )
            .is_err()
        );
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (&review.lookup_id, "fixture", "other", &review.confirmation),
                &p,
                100,
                no_run
            )
            .is_err()
        );
        assert!(
            check_locked(
                &store,
                intent.clone(),
                (&review.lookup_id, "wrong", "main", &review.confirmation),
                &p,
                100,
                no_run
            )
            .is_err()
        );
        assert!(check_locked(&store, intent.clone(), req, &p, 100 + TTL_MS + 1, no_run).is_err());
        let mut changed = p.clone();
        changed.runtime_fingerprint = "different-runtime".into();
        assert!(check_locked(&store, intent.clone(), req, &changed, 100, no_run).is_err());
        let mut changed = p.clone();
        changed.fingerprint = "different-config".into();
        assert!(check_locked(&store, intent.clone(), req, &changed, 100, no_run).is_err());
        fs::write(repo.join("package.json"), b"{}").unwrap();
        assert!(check_locked(&store, intent.clone(), req, &p, 100, no_run).is_err());
        repository::git(&repo, &["add", "package.json"]).unwrap();
        fs::write(repo.join("package.json"), &mb).unwrap();
        assert!(check_locked(&store, intent.clone(), req, &p, 100, no_run).is_err());
        repository::git(&repo, &["reset", "HEAD", "--", "package.json"]).unwrap();
        fs::write(
            repo.join(".npmrc"),
            b"registry=https://registry.example.invalid/\n",
        )
        .unwrap();
        assert!(check_locked(&store, intent.clone(), req, &p, 100, no_run).is_err());
        fs::remove_file(repo.join(".npmrc")).unwrap();
        fs::write(repo.join("yarn.lock"), b"competing lock").unwrap();
        assert!(check_locked(&store, intent.clone(), req, &p, 100, no_run).is_err());
        fs::remove_file(repo.join("yarn.lock")).unwrap();
        let observed = |manifest: &[u8], selected: &[LookupRow]| {
            assert_eq!(manifest, mb);
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].name, "@fixture/private");
            Ok(vec![LookupResultRow {
                id: selected[0].id.clone(),
                locked: "1.0.0".into(),
                versions: vec!["2.0.0".into(), "1.2.0".into()],
                recommended: Some("1.2.0".into()),
                status: "checked".into(),
            }])
        };
        let result = check_locked(&store, intent.clone(), req, &p, 100, observed).unwrap();
        assert!(result.committed_dirty_lookup);
        assert_eq!(
            serde_json::to_value(&result).unwrap()["committedDirtyLookup"],
            true
        );
        assert_eq!(result.rows[0].recommended.as_deref(), Some("1.2.0"));
        assert!(check_locked(&store, intent.clone(), req, &p, 100, no_run).is_err());
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), mb);
        assert_eq!(fs::read(repo.join("package-lock.json")).unwrap(), lb);
        assert_eq!(
            fs::read(repo.join("test.js")).unwrap(),
            b"unrelated local work\n"
        );
        // Relevant drift after the single request discards the result and keeps
        // the receipt consumed: never replay a request under changed scope.
        let review = make_review();
        let intent: Intent = store
            .get(state::LOCAL_NPM_LOOKUPS, &review.lookup_id)
            .unwrap();
        let req = (
            &review.lookup_id[..],
            "fixture",
            "main",
            &review.confirmation[..],
        );
        assert!(
            check_locked(
                &store,
                intent.clone(),
                req,
                &p,
                100,
                |manifest, selected| {
                    let result = observed(manifest, selected);
                    fs::write(repo.join("package-lock.json"), b"{}").unwrap();
                    result
                }
            )
            .is_err()
        );
        fs::write(repo.join("package-lock.json"), &lb).unwrap();
        assert!(check_locked(&store, intent, req, &p, 100, no_run).is_err());
        // Cleaning unrelated work removes the dirty-apply capability and
        // never converts this signed mode into an ordinary lookup. The
        // earlier ordinary report cannot bypass the preview epoch.
        fs::write(repo.join("test.js"), b"committed source\n").unwrap();
        assert!(latest(&store, "fixture", "main", &preview.scan_id, true).is_err());
        assert!(latest(&store, "fixture", "main", &preview.scan_id, false).is_err());
        assert!(latest(&store, "fixture", "main", &ordinary, false).is_err());
        repository::git(&repo, &["commit", "--allow-empty", "-m", "new head"]).unwrap();
        assert!(latest(&store, "fixture", "main", &preview.scan_id, true).is_err());
    }
}
