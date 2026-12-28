use crate::{Result, alternative_node::upgrade::PublicProof, approval::Change, npm};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

const CONTEXT_FLAGS: &[&str] = &["dev", "optional", "devOptional"];
const MANIFEST_FIELDS: &[&str] = &["license", "engines", "bin", "funding", "deprecated"];
const EDGE_FIELDS: &[&str] = &[
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "devDependencies",
    "peerDependenciesMeta",
];

fn object(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| "Expected an exact lock JSON object".into())
}
fn absent_or_empty(v: Option<&Value>) -> bool {
    v.is_none_or(|v| {
        v.as_object().is_some_and(|m| m.is_empty()) || v.as_array().is_some_and(|a| a.is_empty())
    })
}
fn root_pairs(m: &Value, l: &Value) -> Result<()> {
    if l.get("lockfileVersion").and_then(Value::as_u64) != Some(3)
        || l.get("dependencies").is_some()
        || [
            "overrides",
            "workspaces",
            "bundleDependencies",
            "bundledDependencies",
        ]
        .iter()
        .any(|k| !absent_or_empty(m.get(k)))
    {
        return Err("Mixed locks currently require an npm v3 root without overrides, workspaces or bundling".into());
    }
    let root = l
        .get("packages")
        .and_then(|x| x.get(""))
        .ok_or("Missing root lock metadata")?;
    for key in npm::DIRECT {
        if m.get(key) != root.get(key) {
            return Err("Root lock declaration mismatch".into());
        }
        if let Some(deps) = m.get(key) {
            for (name, spec) in object(deps)? {
                if !npm::package_name(name) || spec.as_str().and_then(npm::range).is_none() {
                    return Err("Mixed root aliases or non-registry declarations cannot establish isolation".into());
                }
            }
        }
    }
    Ok(())
}
fn structural(m: &Value, l: &Value, name: &str) -> Result<()> {
    root_pairs(m, l)?;
    if !npm::package_name(name) {
        return Err("Invalid selected public name".into());
    }
    let pkgs = object(l.get("packages").ok_or("Missing lock packages")?)?;
    let selected_path = format!("node_modules/{name}");
    let selected = pkgs
        .get(&selected_path)
        .ok_or("Selected root lock record missing")?;
    if npm::evidence(selected, name) != "public_npm"
        || npm::DIRECT
            .iter()
            .filter(|k| m.get(*k).and_then(|x| x.get(name)).is_some())
            .count()
            != 1
        || object(selected)?.keys().any(|k| {
            !["version", "resolved", "integrity"].contains(&k.as_str())
                && !CONTEXT_FLAGS.contains(&k.as_str())
                && !MANIFEST_FIELDS.contains(&k.as_str())
        })
    {
        return Err(
            "Selected package has ambiguous public provenance or unsupported lock metadata".into(),
        );
    }
    for (path, meta) in pkgs {
        if path.is_empty() || path == &selected_path {
            continue;
        }
        let other =
            npm::lock_name(path).ok_or("Unknown lock path; may have hidden resolution edges")?;
        if other == name
            || meta.get("link").is_some()
            || meta.get("inBundle").is_some()
            || meta
                .get("name")
                .is_some_and(|n| n.as_str() != Some(other.as_str()))
            || meta
                .get("version")
                .and_then(Value::as_str)
                .and_then(npm::strict_version)
                .is_none()
        {
            return Err(
                "Mixed lock has ambiguous alias, link, bundle or duplicate selected package".into(),
            );
        }
        let map = object(meta)?;
        // All unselected entries must use recognisable package-lock metadata.
        // No unknown edge-bearing data is accepted, but private URLs are never fetched.
        if map.keys().any(|k| {
            ![
                "name",
                "version",
                "resolved",
                "integrity",
                "license",
                "engines",
                "bin",
                "funding",
                "deprecated",
                "dev",
                "optional",
                "devOptional",
                "hasInstallScript",
                "os",
                "cpu",
                "libc",
                "peer",
                "hasShrinkwrap",
            ]
            .contains(&k.as_str())
                && !EDGE_FIELDS.contains(&k.as_str())
        }) || meta.get("hasShrinkwrap").is_some()
        {
            return Err("Unknown lock entry structure; cannot establish isolation".into());
        }
        for key in EDGE_FIELDS {
            if let Some(v) = meta.get(*key) {
                for (dependency, descriptor) in object(v)? {
                    if dependency == name
                        || (key != &"peerDependenciesMeta"
                            && descriptor.as_str().is_none_or(|s| {
                                s.contains("npm:")
                                    || s.contains("file:")
                                    || s.contains("link:")
                                    || s.contains("workspace:")
                            }))
                    {
                        return Err("Selected package has a reverse dependency or ambiguous alias; safe isolated draft unavailable".into());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Report-only structural preflight. Exact public-release metadata is still required.
pub fn eligible_structure(manifest: &Value, lock: &Value, name: &str) -> bool {
    structural(manifest, lock, name).is_ok()
}

/// Pure, review-only, mixed npm v3 leaf draft. The caller binds both exact metadata
/// lookups to signed reviewed consent. No dependency manager or customer scripts run.
pub fn prepare_draft(
    manifest: &Value,
    lock: &Value,
    selections: &[Change],
    mut exact: impl FnMut(&str, &str) -> Result<Value>,
) -> Result<(Value, Value)> {
    if selections.is_empty() || selections.len() > 20 {
        return Err("Review 1â€“20 exact leaf updates".into());
    }
    let mut seen = BTreeSet::new();
    // Validate every structure and name before any external lookup can occur.
    for change in selections {
        if !seen.insert(&change.name)
            || !npm::WRITABLE.contains(&change.category.as_str())
            || manifest
                .get(&change.category)
                .and_then(|x| x.get(&change.name))
                .and_then(Value::as_str)
                != Some(change.declared.as_str())
            || npm::locked(lock, &change.name).as_deref() != Some(change.from.as_str())
            || !npm::stable(&change.from)
                .zip(npm::stable(&change.target))
                .is_some_and(|(a, b)| a < b)
            || npm::range(&change.declared).is_none()
        {
            return Err("Invalid exact reviewed leaf selection".into());
        }
        structural(manifest, lock, &change.name)?;
    }
    let mut m = manifest.clone();
    let mut l = lock.clone();
    for change in selections {
        let path = format!("node_modules/{}", change.name);
        let entry = &lock["packages"][&path];
        let old = exact(&change.name, &change.from)?;
        let new = exact(&change.name, &change.target)?;
        let a = PublicProof::from_exact_metadata(&change.name, &change.from, &old)?;
        let b = PublicProof::from_exact_metadata(&change.name, &change.target, &new)?;
        if a.unsupported_resolution_features
            || b.unsupported_resolution_features
            || !absent_or_empty(old.get("scripts"))
            || !absent_or_empty(new.get("scripts"))
            || !a.dependencies.is_empty()
            || !b.dependencies.is_empty()
            || entry.get("resolved").and_then(Value::as_str) != Some(&a.tarball)
            || entry.get("integrity").and_then(Value::as_str) != Some(&a.integrity)
            || MANIFEST_FIELDS
                .iter()
                .any(|k| entry.get(*k) != old.get(*k) || old.get(*k) != new.get(*k))
        {
            return Err("Selected leaf's exact source or dependency metadata is incompatible with a safe isolated draft".into());
        }
        m[&change.category][&change.name] = Value::String(change.target.clone());
        l["packages"][""][&change.category][&change.name] = Value::String(change.target.clone());
        l["packages"][&path]["version"] = Value::String(change.target.clone());
        l["packages"][&path]["resolved"] = Value::String(b.tarball);
        l["packages"][&path]["integrity"] = Value::String(b.integrity);
    }
    root_pairs(&m, &l)?;
    Ok((m, l))
}

/// A review candidate can be reopened with the same signed exact proof, never
/// accepting unrelated lock or manifest changes.
pub fn verify_draft(
    before_manifest: &Value,
    before_lock: &Value,
    selections: &[Change],
    after_manifest: &Value,
    after_lock: &Value,
    exact: impl FnMut(&str, &str) -> Result<Value>,
) -> Result<()> {
    let expected = prepare_draft(before_manifest, before_lock, selections, exact)?;
    if &expected.0 != after_manifest || &expected.1 != after_lock {
        return Err("Mixed lock draft contains an unrelated or unreviewed change".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    fn proof(name: &str, version: &str, salt: u8) -> Value {
        json!({"name":name,"version":version,"dist":{"tarball":format!("https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"),"integrity":format!("sha512-{}",STANDARD.encode([salt;64]))}})
    }
    fn fixture() -> (Value, Value, Change) {
        let m = json!({"name":"fixture","dependencies":{"public-leaf":"^1.0.0","@hidden/private":"1.0.0"}});
        let a = proof("public-leaf", "1.0.0", 1);
        let l = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/public-leaf":{"version":"1.0.0","resolved":a["dist"]["tarball"],"integrity":a["dist"]["integrity"]},"node_modules/@hidden/private":{"version":"1.0.0","resolved":"https://private.example.invalid/private.tgz","integrity":"opaque"}}});
        let c = Change {
            id: "dependencies:public-leaf".into(),
            category: "dependencies".into(),
            name: "public-leaf".into(),
            from: "1.0.0".into(),
            target: "1.1.0".into(),
            declared: "^1.0.0".into(),
            update_type: "minor".into(),
        };
        (m, l, c)
    }
    fn exact(n: &str, v: &str) -> Result<Value> {
        assert_eq!(n, "public-leaf");
        Ok(proof(n, v, if v == "1.0.0" { 1 } else { 2 }))
    }
    #[test]
    fn mixed_leaf_draft_never_fetches_private_and_retains_unrelated_records() {
        let (m, l, c) = fixture();
        assert!(eligible_structure(&m, &l, &c.name));
        let mut calls = 0;
        let (after_m, mut after_l) = prepare_draft(&m, &l, std::slice::from_ref(&c), |n, v| {
            calls += 1;
            exact(n, v)
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            after_l["packages"]["node_modules/@hidden/private"],
            l["packages"]["node_modules/@hidden/private"]
        );
        verify_draft(&m, &l, std::slice::from_ref(&c), &after_m, &after_l, exact).unwrap();
        after_l["packages"]["node_modules/@hidden/private"]["version"] = json!("9.0.0");
        assert!(verify_draft(&m, &l, &[c], &after_m, &after_l, exact).is_err());
    }
    #[test]
    fn signed_mixed_preview_is_one_time_and_reopens_without_lookup() {
        let (m, l, c) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
        ] {
            repository::git(&repo, &args).unwrap();
        }
        std::fs::write(repo.join("package.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        std::fs::write(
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
                public_npm: true,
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
        let (scan_id, report) = project::scan_with(&store, "fixture", Some("main"), &|n| {
            assert_eq!(n, "public-leaf");
            Ok(scan::Metadata {
                versions: vec!["1.0.0".into(), "1.1.0".into()],
                latest: Some("1.1.0".into()),
                source: None,
            })
        })
        .unwrap();
        assert!(report.report.rows.iter().all(|row| !row.actionable));
        assert_eq!(
            draftable_rows(&store, &scan_id, "fixture", "main").unwrap(),
            vec![c.id.clone()]
        );
        let sel = [Selection {
            id: c.id.clone(),
            target: Some(c.target.clone()),
        }];
        let reviewed = review(&store, &scan_id, "fixture", "main", &sel).unwrap();
        assert!(
            preview_with(
                &store,
                &reviewed.intent_id,
                "fixture",
                "main",
                "wrong",
                |_, _| panic!("no lookup")
            )
            .is_err()
        );
        let actual = preview_with(
            &store,
            &reviewed.intent_id,
            "fixture",
            "main",
            &reviewed.confirmation,
            exact,
        )
        .unwrap();
        assert!(
            preview_with(
                &store,
                &reviewed.intent_id,
                "fixture",
                "main",
                &reviewed.confirmation,
                |_, _| panic!("no repeat lookup")
            )
            .is_err()
        );
        let (after_m, after_l) = draft_bytes(&store, &actual.draft_id, "fixture", "main").unwrap();
        let after_m: Value = serde_json::from_slice(&after_m).unwrap();
        let after_l: Value = serde_json::from_slice(&after_l).unwrap();
        verify_draft(&m, &l, &[c], &after_m, &after_l, exact).unwrap();
        assert_eq!(
            std::fs::read(repo.join("package.json")).unwrap(),
            serde_json::to_vec(&m).unwrap()
        );
        assert_eq!(
            std::fs::read(repo.join("package-lock.json")).unwrap(),
            serde_json::to_vec(&l).unwrap()
        );
        assert!(crate::approval::create_plan(&store, &scan_id, &sel).is_err());
        std::fs::write(repo.join("dirty.txt"), b"local test").unwrap();
        assert!(draft_bytes(&store, &actual.draft_id, "fixture", "main").is_err());
    }
    #[test]
    fn mixed_draft_refuses_reverse_edges_unknown_fields_and_new_dependencies() {
        let (m, mut l, c) = fixture();
        let private = "node_modules/@hidden/private";
        l["packages"][private]["dependencies"] = json!({"public-leaf":"^1"});
        assert!(
            prepare_draft(&m, &l, std::slice::from_ref(&c), |_, _| panic!("no lookup")).is_err()
        );
        l["packages"][private]
            .as_object_mut()
            .unwrap()
            .remove("dependencies");
        l["packages"][private]["unknown"] = json!(true);
        assert!(
            prepare_draft(&m, &l, std::slice::from_ref(&c), |_, _| panic!("no lookup")).is_err()
        );
        l["packages"][private]
            .as_object_mut()
            .unwrap()
            .remove("unknown");
        assert!(
            prepare_draft(&m, &l, &[c], |n, v| {
                let mut p = exact(n, v)?;
                if v == "1.1.0" {
                    p["dependencies"] = json!({"other":"^1"});
                }
                Ok(p)
            })
            .is_err()
        );
    }
}
use crate::{
    approval::{Selection, StoredScan},
    project, repository, scan,
    state::{self, Store},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftIntent {
    pub scan_id: String,
    pub project: project::Binding,
    pub branch: String,
    pub commit: String,
    pub created_at_ms: u64,
    pub changes: Vec<Change>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftReview {
    pub intent_id: String,
    pub confirmation: String,
    pub changes: Vec<Change>,
    pub note: &'static str,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftPreview {
    pub draft_id: String,
    pub changes: Vec<Change>,
    pub note: &'static str,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Evidence {
    intent_id: String,
    exact: BTreeMap<String, Value>,
    after_manifest: String,
    after_lock: String,
}
const NOTE: &str = "Review-only mixed npm draft. No repository files changed, private packages queried, dependency manager run, or compatibility checks performed. BranchMint cannot apply this draft.";
fn report_input(
    store: &Store,
    scan_id: &str,
    project_id: &str,
    branch: &str,
) -> Result<(StoredScan, Value, Value)> {
    let latest =
        project::latest_report(store, project_id, Some(branch))?.ok_or("Latest report required")?;
    if latest.scan_id != scan_id || latest.stale || latest.working_tree_dirty {
        return Err("Report is not the latest clean checkout; recheck first".into());
    }
    let stored = latest.stored;
    let r = &stored.report;
    let bound = r
        .project
        .as_ref()
        .ok_or("Registered project report required")?;
    if bound.id != project_id
        || r.scope.branch != branch
        || r.mode != "committed"
        || r.registry != "public-npm"
        || r.ecosystem != "npm"
        || !r.root_node
        || r.scope.dirty
        || r.root_coverage_incomplete
        || !r.coverage_warnings.is_empty()
    {
        return Err("Fresh clean committed root npm report required".into());
    }
    project::verify_binding(
        store,
        Some(bound),
        &r.scope.repo,
        branch,
        &r.registry,
        &r.allowed_scopes,
    )?;
    if repository::scope(&r.scope.repo, branch)? != r.scope {
        return Err("Checkout changed; rescan before reviewing a mixed lock draft".into());
    }
    let m = repository::snapshot_file(&r.scope, "package.json", false)?
        .ok_or("Missing committed manifest")?;
    let l = repository::snapshot_file(&r.scope, "package-lock.json", false)?
        .ok_or("Missing committed lock")?;
    if scan::hash(&m) != r.source_digests.manifest
        || r.source_digests.lock.as_deref() != Some(scan::hash(&l).as_str())
    {
        return Err("Source digests changed".into());
    }
    let m = crate::upgrade_pnpm::strict_json(&m)?;
    let l = crate::upgrade_pnpm::strict_json(&l)?;
    root_pairs(&m, &l)?;
    // Keep the existing full-public resolver path unchanged.
    if object(&l["packages"])?
        .iter()
        .filter(|(p, _)| !p.is_empty())
        .all(|(p, meta)| {
            npm::lock_name(p).is_some_and(|name| {
                npm::evidence(meta, &name) == "public_npm"
                    && meta
                        .get("version")
                        .and_then(Value::as_str)
                        .and_then(npm::strict_version)
                        .is_some()
            })
        })
    {
        return Err("Not a mixed npm lock; use the existing upgrade workflow".into());
    }
    Ok((stored, m, l))
}
fn reviewed_changes(
    stored: &StoredScan,
    manifest: &Value,
    lock: &Value,
    selections: &[Selection],
) -> Result<Vec<Change>> {
    let r = &stored.report;
    if selections.is_empty() || selections.len() > 20 {
        return Err("Select 1â€“20 exact public leaf updates".into());
    }
    let mut seen = BTreeSet::new();
    let mut changes = Vec::new();
    for selection in selections {
        if !seen.insert(&selection.id) {
            return Err("Duplicate mixed draft row".into());
        }
        let row = r
            .rows
            .iter()
            .find(|row| row.id == selection.id)
            .ok_or("Unknown mixed draft row")?;
        let name = row.name.as_deref().ok_or("Missing package name")?;
        let target = selection
            .target
            .as_deref()
            .ok_or("Exact recommended version required")?;
        let from = row.locked.as_deref().ok_or("Missing locked version")?;
        let declared = row.declared.as_str().ok_or("Invalid declared range")?;
        let scoped = !name.starts_with('@')
            || r.allowed_scopes
                .iter()
                .any(|s| s == name || name.split_once('/').is_some_and(|(scope, _)| s == scope));
        if !scoped
            || row.registry_evidence != "public_npm"
            || row.status != "update_available"
            || row.recommended.as_deref() != Some(target)
            || row.reason_code.as_deref() != Some("registry_provenance")
            || row.id != format!("{}:{name}", row.category)
            || !npm::WRITABLE.contains(&row.category.as_str())
            || !npm::stable(from)
                .zip(npm::stable(target))
                .is_some_and(|(a, b)| a < b)
            || !npm::stable(from)
                .zip(npm::range(declared))
                .is_some_and(|(v, r)| r.satisfies(&v))
            || !eligible_structure(manifest, lock, name)
        {
            return Err("Package cannot be safely drafted from this mixed lock".into());
        }
        changes.push(Change {
            id: row.id.clone(),
            category: row.category.clone(),
            name: name.into(),
            from: from.into(),
            declared: declared.into(),
            target: target.into(),
            update_type: row.update_type.clone().ok_or("Missing update type")?,
        });
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(changes)
}
/// Local authenticated browser route only. No lookup; reveal just selectable public rows.
pub fn draftable_rows(
    store: &Store,
    scan_id: &str,
    project_id: &str,
    branch: &str,
) -> Result<Vec<String>> {
    let (stored, m, l) = report_input(store, scan_id, project_id, branch)?;
    Ok(stored
        .report
        .rows
        .iter()
        .filter(|row| {
            reviewed_changes(
                &stored,
                &m,
                &l,
                &[Selection {
                    id: row.id.clone(),
                    target: row.recommended.clone(),
                }],
            )
            .is_ok()
        })
        .map(|r| r.id.clone())
        .collect())
}
/// Local-only lock diagnosis: never emits registry URLs, metadata values or arbitrary invalid paths.
pub fn diagnostics(store: &Store, scan_id: &str, project_id: &str, branch: &str) -> Result<Value> {
    let (_stored, _m, lock) = report_input(store, scan_id, project_id, branch)?;
    let mut blocked = Vec::new();
    let mut total = 0usize;
    for (path, entry) in object(&lock["packages"])? {
        if path.is_empty() {
            continue;
        }
        let name = npm::lock_name(path);
        let reason = match name.as_deref() {
            None => "Unrecognized lock path",
            Some(n) if npm::evidence(entry, n) == "non_public" => {
                "Non-public origin; no lookup permitted"
            }
            Some(n) if npm::evidence(entry, n) != "public_npm" => {
                "Public source/integrity not independently established"
            }
            Some(_)
                if entry
                    .get("version")
                    .and_then(Value::as_str)
                    .and_then(npm::strict_version)
                    .is_none() =>
            {
                "Unverified locked version"
            }
            Some(_) => continue,
        };
        total += 1;
        if blocked.len() < 100 {
            blocked.push(serde_json::json!({"path": if name.is_some() && path.len()<=500 { path.as_str() } else {"(unrecognized lock path)"}, "reason":reason}));
        }
    }
    Ok(
        serde_json::json!({"rows":draftable_rows(store, scan_id, project_id, branch)?, "blocked":blocked, "blockedTotal":total}),
    )
}
/// Signed review binds exact selected public versions and current project snapshot.
pub fn review(
    store: &Store,
    scan_id: &str,
    project_id: &str,
    branch: &str,
    selections: &[Selection],
) -> Result<DraftReview> {
    let _lease = store.operation_lease("projects", project_id)?;
    let (stored, m, l) = report_input(store, scan_id, project_id, branch)?;
    let changes = reviewed_changes(&stored, &m, &l, selections)?;
    let intent = DraftIntent {
        scan_id: scan_id.into(),
        project: stored.report.project.unwrap(),
        branch: branch.into(),
        commit: stored.report.scope.commit,
        created_at_ms: crate::approval::now_ms()?,
        changes: changes.clone(),
    };
    let intent_id = store.put(state::MIXED_NPM_INTENTS, &intent)?;
    Ok(DraftReview {
        confirmation: format!("DRAFT MIXED {}", &intent_id[..12]),
        intent_id,
        changes,
        note: NOTE,
    })
}
fn read_intent(
    store: &Store,
    intent_id: &str,
    project_id: &str,
    branch: &str,
) -> Result<(DraftIntent, Value, Value)> {
    let intent: DraftIntent = store.get(state::MIXED_NPM_INTENTS, intent_id)?;
    if intent.project.id != project_id || intent.branch != branch {
        return Err("Draft belongs to another project or branch".into());
    }
    let (stored, m, l) = report_input(store, &intent.scan_id, project_id, branch)?;
    if stored.report.project.as_ref() != Some(&intent.project)
        || stored.report.scope.commit != intent.commit
    {
        return Err("Draft source changed; rescan".into());
    }
    let selections = intent
        .changes
        .iter()
        .map(|c| Selection {
            id: c.id.clone(),
            target: Some(c.target.clone()),
        })
        .collect::<Vec<_>>();
    if reviewed_changes(&stored, &m, &l, &selections)? != intent.changes {
        return Err("Draft review no longer matches source".into());
    }
    Ok((intent, m, l))
}
/// Confirmed exact public metadata only; returns local summary, never raw private lock.
pub fn preview(
    store: &Store,
    intent_id: &str,
    project_id: &str,
    branch: &str,
    confirmation: &str,
) -> Result<DraftPreview> {
    let registry = crate::registry::PublicRegistry::default();
    preview_with(
        store,
        intent_id,
        project_id,
        branch,
        confirmation,
        |n, v| registry.fetch_exact_release(n, v),
    )
}
fn preview_with(
    store: &Store,
    intent_id: &str,
    project_id: &str,
    branch: &str,
    confirmation: &str,
    mut fetch: impl FnMut(&str, &str) -> Result<Value>,
) -> Result<DraftPreview> {
    let _lease = store.operation_lease("projects", project_id)?;
    let (intent, m, l) = read_intent(store, intent_id, project_id, branch)?;
    if confirmation != format!("DRAFT MIXED {}", &intent_id[..12])
        || crate::approval::now_ms()? < intent.created_at_ms
        || crate::approval::now_ms()?.saturating_sub(intent.created_at_ms) > 15 * 60 * 1000
    {
        return Err("Draft confirmation missing or expired; review again".into());
    }
    // Existing local checkpoint domain gives a one-time consumed request,
    // preventing re-sends/retries after network failures.
    let consumed = scan::hash(format!("mixed-npm-preview:{intent_id}").as_bytes());
    if store
        .named_get::<String>("checkpoints", &consumed)?
        .is_some()
    {
        return Err("Draft confirmation already used; review again".into());
    }
    store.named_save("checkpoints", &consumed, &intent_id.to_owned(), None)?;
    let mut exact = BTreeMap::new();
    let (after_m, after_l) = prepare_draft(&m, &l, &intent.changes, |n, v| {
        let result = fetch(n, v)?;
        exact.insert(format!("{n}@{v}"), result.clone());
        Ok(result)
    })?;
    read_intent(store, intent_id, project_id, branch)?;
    let evidence = Evidence {
        intent_id: intent_id.into(),
        exact,
        after_manifest: scan::hash(&serde_json::to_vec(&after_m)?),
        after_lock: scan::hash(&serde_json::to_vec(&after_l)?),
    };
    let draft_id = store.put(state::MIXED_NPM_DRAFTS, &evidence)?;
    Ok(DraftPreview {
        draft_id,
        changes: intent.changes,
        note: NOTE,
    })
}
/// Local-only explicit download/readback can obtain canonical candidate bytes.
/// Never invoke this from chat, MCP or automatic actions.
pub fn draft_bytes(
    store: &Store,
    draft_id: &str,
    project_id: &str,
    branch: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let _lease = store.operation_lease("projects", project_id)?;
    let evidence: Evidence = store.get(state::MIXED_NPM_DRAFTS, draft_id)?;
    let (intent, m, l) = read_intent(store, &evidence.intent_id, project_id, branch)?;
    let (after_m, after_l) = prepare_draft(&m, &l, &intent.changes, |n, v| {
        evidence
            .exact
            .get(&format!("{n}@{v}"))
            .cloned()
            .ok_or_else(|| "Missing signed exact proof".into())
    })?;
    let (mb, lb) = (serde_json::to_vec(&after_m)?, serde_json::to_vec(&after_l)?);
    if scan::hash(&mb) != evidence.after_manifest || scan::hash(&lb) != evidence.after_lock {
        return Err("Signed draft changed".into());
    }
    Ok((
        serde_json::to_vec_pretty(&after_m)?,
        serde_json::to_vec_pretty(&after_l)?,
    ))
}
