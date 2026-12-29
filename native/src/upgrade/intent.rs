//! Signed local resolver intent from a fresh configured project report.
//! No resolver/network call occurs here. Narrow exact direct versions only;
//! full registry proof and trusted runtime validation are independent gates.
use super::{Adapter, SCHEMA, Target, pair, snapshot};
use crate::{
    Result,
    approval::{self, Change, Selection, StoredScan},
    npm, project,
    repository::Scope,
    scan::{self, Digests},
    state::{SCANS, Store, UPGRADE_INTENTS, UPGRADE_PREPARE_RECEIPTS},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
const AGE_MS: u64 = 30 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionProof {
    pub name: String,
    pub version: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Intent {
    schema: u32,
    pub scan_id: String,
    pub target: Target,
    pub scope: Scope,
    pub project: project::Binding,
    pub source: Digests,
    pub registry: String,
    pub changes: Vec<Change>,
    pub public_versions: Vec<VersionProof>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareReceipt {
    schema: u32,
    pub intent_id: String,
    pub project: project::Binding,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub trusted_checks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_identity: Option<super::runner::RuntimeIdentity>,
    nonce: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntentBinding {
    pub intent_id: String,
    pub receipt_id: String,
    pub project: project::Binding,
}
struct DirectRow<'a> {
    id: &'a str,
    category: &'a str,
    name: &'a str,
    declared: &'a str,
    locked: &'a str,
    recommended: Option<&'a str>,
    status: &'a str,
}
fn exact(v: &str) -> bool {
    npm::stable(v).is_some_and(|x| x.to_string() == v)
}
fn update_type(from: &str, target: &str) -> Result<String> {
    let a = npm::stable(from)
        .filter(|_| exact(from))
        .ok_or("Exact stable source version required")?;
    let b = npm::stable(target)
        .filter(|_| exact(target))
        .ok_or("Exact stable target version required")?;
    if b <= a {
        return Err("Target is not a newer stable version".into());
    }
    Ok(if a.major != b.major {
        "major"
    } else if a.minor != b.minor {
        "minor"
    } else {
        "patch"
    }
    .into())
}
fn exact_update(row: &DirectRow<'_>, target: Option<&str>) -> Result<Change> {
    let target = target
        .or(row.recommended)
        .ok_or("No reviewed recommended target")?;
    if row.status != "update_available" || row.recommended != Some(target) {
        return Err("Select only the exact recommended target from fresh report".into());
    }
    Ok(Change {
        id: row.id.into(),
        category: row.category.into(),
        name: row.name.into(),
        from: row.locked.into(),
        declared: row.declared.into(),
        target: target.into(),
        update_type: update_type(row.locked, target)?,
    })
}
fn node_rows<'a>(
    r: &'a scan::Report,
    p: &project::Profile,
    adapter: Adapter,
    m: &[u8],
    l: &[u8],
) -> Result<Vec<DirectRow<'a>>> {
    let (ecosystem, registry) = match adapter {
        Adapter::PnpmV9 => ("pnpm", "public-npm"),
        Adapter::YarnClassic | Adapter::YarnBerry => ("yarn", "public-yarn"),
        Adapter::BunText => ("bun", "public-bun"),
        _ => return Err("Not a root Node adapter".into()),
    };
    if r.ecosystem != ecosystem
        || r.registry != registry
        || !r.root_complete()
        || r.summary.total != r.rows.len()
    {
        return Err("Complete exact root public manager report required".into());
    }
    let manifest = crate::upgrade_pnpm::strict_json(m)?;
    let pin = manifest
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .ok_or("Exact installed manager pin required")?;
    let prefix = match adapter {
        Adapter::PnpmV9 => "pnpm@",
        Adapter::YarnClassic | Adapter::YarnBerry => "yarn@",
        Adapter::BunText => "bun@",
        _ => unreachable!(),
    };
    let v = pin
        .strip_prefix(prefix)
        .and_then(npm::stable)
        .filter(|v| pin == format!("{prefix}{v}"))
        .ok_or("Exact canonical manager pin required")?;
    if !matches!(
        (adapter, v.major),
        (Adapter::PnpmV9, 9)
            | (Adapter::YarnClassic, 1)
            | (Adapter::YarnBerry, 4)
            | (Adapter::BunText, 1)
    ) {
        return Err("Unsupported pinned manager generation".into());
    }
    if adapter == Adapter::YarnClassic
        && crate::alternative_node::Lock::yarn(l)?.kind != "yarn-classic-v1"
    {
        return Err("Berry remains strict upgrade blocked".into());
    }
    if adapter == Adapter::YarnBerry
        && (pin != "yarn@4.19.0" || crate::alternative_node::Lock::yarn(l)?.kind != "yarn-berry")
    {
        return Err("Exact Berry v4.19.0 lock scope required".into());
    }
    let mut rows = Vec::new();
    for row in &r.rows {
        let name = row
            .name
            .as_deref()
            .filter(|n| npm::package_name(n))
            .ok_or("Invalid package name in root report")?;
        let declared = row
            .declared
            .as_str()
            .ok_or("Unsupported direct declaration")?;
        let locked = row.locked.as_deref().ok_or("Direct lock unresolved")?;
        let provenance = match adapter {
            Adapter::PnpmV9 => {
                p.public_npm
                    && matches!(
                        row.registry_evidence.as_str(),
                        "public_npm" | "implicit_pnpm"
                    )
                    && (row.registry_evidence != "implicit_pnpm" && !name.starts_with('@')
                        || p.allowed_scopes.iter().any(|s| {
                            s == name || name.split_once('/').is_some_and(|(scope, _)| s == scope)
                        }))
            }
            Adapter::YarnClassic | Adapter::YarnBerry => {
                p.public_yarn_packages.iter().any(|s| s == name)
                    && matches!(
                        row.registry_evidence.as_str(),
                        "public_npm" | "implicit_yarn"
                    )
            }
            Adapter::BunText => {
                p.public_bun_packages.iter().any(|s| s == name)
                    && matches!(
                        row.registry_evidence.as_str(),
                        "public_npm" | "implicit_bun"
                    )
            }
            _ => false,
        };
        if !provenance
            || !matches!(row.category.as_str(), "dependencies" | "devDependencies")
            || row.id != format!("{}:{name}", row.category)
            || declared != locked
            || !exact(locked)
            || !matches!(row.status.as_str(), "up_to_date" | "update_available")
        {
            return Err("Narrow initial resolver requires all direct stable exact pins, checked public provenance and no peer/optional/override entries".into());
        }
        rows.push(DirectRow {
            id: &row.id,
            category: &row.category,
            name,
            declared,
            locked,
            recommended: row.recommended.as_deref(),
            status: &row.status,
        });
    }
    Ok(rows)
}
fn composer_rows<'a>(
    r: &'a scan::Report,
    p: &project::Profile,
    source: &Digests,
) -> Result<Vec<DirectRow<'a>>> {
    let groups: Vec<_> = r
        .composer_reports
        .iter()
        .filter(|g| g.root == ".")
        .collect();
    let [g] = groups.as_slice() else {
        return Err("One exact Composer root report required".into());
    };
    if g.source_digests.as_ref() != Some(source) || g.summary.total != g.rows.len() {
        return Err("Composer report source differs".into());
    }
    let mut rows = Vec::new();
    let mut platform = 0;
    for row in &g.rows {
        if row.reason_code == "platform_requirement"
            && crate::composer::upgrade_platform(&row.name)
            && row.status == "unsupported"
        {
            platform += 1;
            continue;
        }
        let declared = row
            .declared
            .as_str()
            .ok_or("Unsupported Composer direct declaration")?;
        let locked = row
            .locked
            .as_deref()
            .ok_or("Composer direct lock unresolved")?;
        if !crate::composer::package_name(&row.name)
            || !p.public_composer_packages.contains(&row.name)
            || row.registry_evidence != "verified_packagist_metadata"
            || !matches!(row.category.as_str(), "require" | "require-dev")
            || row.id != format!("composer:.:{}:{}", row.category, row.name)
            || declared != locked
            || !exact(locked)
            || !matches!(row.status.as_str(), "up_to_date" | "update_available")
        {
            return Err("Every Composer direct package needs exact stable pin and independently reviewed public metadata".into());
        }
        rows.push(DirectRow {
            id: &row.id,
            category: &row.category,
            name: &row.name,
            declared,
            locked,
            recommended: row.recommended.as_deref(),
            status: &row.status,
        });
    }
    // Platform rows are not package lookups and must be unchanged; the actual
    // resolver/validation must separately verify installed PHP/platform.
    if g.summary.unchecked != platform {
        return Err("Composer report contains unresolved package coverage".into());
    }
    Ok(rows)
}
pub(super) fn validate_composer_report_rows(
    r: &scan::Report,
    p: &project::Profile,
    source: &Digests,
) -> Result<()> {
    let rows = composer_rows(r, p, source)?;
    if rows.is_empty()
        || rows.len() > 20
        || rows
            .iter()
            .map(|row| row.name)
            .collect::<BTreeSet<_>>()
            .len()
            != rows.len()
    {
        return Err("Unsupported or duplicate exact direct Composer report rows".into());
    }
    Ok(())
}
pub(super) fn derive(
    store: &Store,
    scan_id: &str,
    adapter: Adapter,
    selections: &[Selection],
    created: u64,
) -> Result<Intent> {
    let stored: StoredScan = store.get(SCANS, scan_id)?;
    let r = &stored.report;
    if stored.local_npm_preview_scan
        || r.mode != "committed"
        || !r.coverage_warnings.is_empty()
        || r.scope.dirty
        || r.scope.checked_out.as_deref() != Some(r.scope.branch.as_str())
        || created < stored.created_at_ms
        || created - stored.created_at_ms > AGE_MS
    {
        return Err("Fresh checked-out clean committed project report required".into());
    }
    let binding = r
        .project
        .as_ref()
        .ok_or("Configure project before preparing upgrades")?;
    let (current, p, branch) = project::select(store, &binding.id, Some(&r.scope.branch))?;
    if current != *binding || p.repo != r.scope.repo || branch != r.scope.branch {
        return Err("Project registration or branch changed".into());
    }
    let target = Target::for_adapter(adapter);
    let (scope, m, l) = snapshot(&r.scope.repo, &r.scope.branch, &target)?;
    let source = pair(&m, &l);
    if scope != r.scope {
        return Err("Scan scope changed; recheck before prepare".into());
    }
    let rows = if adapter == Adapter::ComposerRoot {
        composer_rows(r, &p, &source)?
    } else {
        if source != r.source_digests {
            return Err("Root manifest or lock changed".into());
        }
        project::verify_binding(
            store,
            Some(binding),
            &scope.repo,
            &scope.branch,
            &r.registry,
            &r.allowed_scopes,
        )?;
        node_rows(r, &p, adapter, &m, &l)?
    };
    if rows.is_empty() || rows.len() > 20 || selections.is_empty() || selections.len() > 20 {
        return Err("Choose up to 20 exact direct targets".into());
    }
    let mut names = BTreeSet::new();
    let mut by_id = BTreeMap::new();
    let mut versions = BTreeSet::new();
    for row in &rows {
        if !names.insert(row.name) || by_id.insert(row.id, row).is_some() {
            return Err("Ambiguous direct package report".into());
        }
        versions.insert(VersionProof {
            name: row.name.into(),
            version: row.locked.into(),
        });
    }
    let mut selected = BTreeSet::new();
    let mut changes = Vec::new();
    for s in selections {
        if !selected.insert(&s.id) {
            return Err("Duplicate selection".into());
        }
        let row = by_id
            .get(s.id.as_str())
            .ok_or("Selection not in exact root direct report")?;
        let c = exact_update(row, s.target.as_deref())?;
        versions.insert(VersionProof {
            name: c.name.clone(),
            version: c.target.clone(),
        });
        changes.push(c);
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    if adapter == Adapter::YarnBerry {
        // Fail closed at report/draft time before any runtime/network probe:
        // only the exact metadata-v10 root direct public leaf scope qualifies.
        let (before, after) =
            crate::alternative_node::upgrade::berry_resolver_scope(&m, &l, &changes)?;
        let union: BTreeSet<_> = before.union(&after).cloned().collect();
        let approved: BTreeSet<_> = versions
            .iter()
            .map(|v| (v.name.clone(), v.version.clone()))
            .collect();
        if union != approved || approved.len() != versions.len() {
            return Err("Berry structural scope differs from exact reviewed versions".into());
        }
    }
    Ok(Intent {
        schema: SCHEMA,
        scan_id: scan_id.into(),
        target,
        scope,
        project: binding.clone(),
        source,
        registry: if adapter == Adapter::ComposerRoot {
            "public-packagist".into()
        } else {
            r.registry.clone()
        },
        changes,
        public_versions: versions.into_iter().collect(),
        created_at_ms: created,
        expires_at_ms: created + AGE_MS,
    })
}
pub fn record_intent(
    store: &Store,
    scan_id: &str,
    adapter: Adapter,
    selections: &[Selection],
) -> Result<(String, Intent)> {
    let plan = derive(store, scan_id, adapter, selections, approval::now_ms()?)?;
    let id = store.put(UPGRADE_INTENTS, &plan)?;
    Ok((id, plan))
}
pub(crate) fn fresh(store: &Store, id: &str, check_time: bool) -> Result<Intent> {
    let plan: Intent = store.get(UPGRADE_INTENTS, id)?;
    if plan.schema != SCHEMA
        || plan.created_at_ms > plan.expires_at_ms
        || plan.expires_at_ms - plan.created_at_ms != AGE_MS
        || (check_time && !(plan.created_at_ms..plan.expires_at_ms).contains(&approval::now_ms()?))
    {
        return Err("Expired preparation intent".into());
    }
    let selections = plan
        .changes
        .iter()
        .map(|c| Selection {
            id: c.id.clone(),
            target: Some(c.target.clone()),
        })
        .collect::<Vec<_>>();
    if derive(
        store,
        &plan.scan_id,
        plan.target.adapter,
        &selections,
        plan.created_at_ms,
    )? != plan
    {
        return Err("Preparation intent no longer matches exact report/profile/scope".into());
    }
    Ok(plan)
}
fn prefix(id: &str) -> Result<&str> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid preparation intent ID".into());
    }
    Ok(&id[..12])
}
/// The local UI must display exact package/version proof scope, resolver
/// network, isolated processing and optional trusted script execution first.
pub fn approve_prepare(
    store: &Store,
    intent_id: &str,
    confirmation: &str,
    trusted_checks_confirmation: Option<&str>,
) -> Result<String> {
    // Historical/fixture metadata-only receipts cannot launch a manager.
    approve_prepare_identity(
        store,
        intent_id,
        confirmation,
        trusted_checks_confirmation,
        None,
    )
}
/// Read the exact canonical local installed identity without running a command.
/// The calling UI must show paths, expected version and fingerprint; this is
/// owner trust, not publisher attestation.
pub fn runtime_preview(
    store: &Store,
    project_id: &str,
    intent_id: &str,
) -> Result<super::runner::RuntimeIdentity> {
    let plan = fresh(store, intent_id, true)?;
    if plan.project.id != project_id {
        return Err("Runtime preview does not belong to selected project".into());
    }
    super::runner::preview_for_intent(&plan)
}
/// Approval binds the exact currently inspected runtime; no auto approval of
/// newly changed path, package bundle or version. Recomputes identity before
/// signing, so arbitrary JSON from the browser cannot qualify a runtime.
pub fn approve_prepare_with_runtime(
    store: &Store,
    project_id: &str,
    intent_id: &str,
    confirmation: &str,
    trusted_checks_confirmation: Option<&str>,
    expected_fingerprint: &str,
    runtime_confirmation: &str,
) -> Result<String> {
    let identity = runtime_preview(store, project_id, intent_id)?;
    confirm_runtime_identity(&identity, expected_fingerprint, runtime_confirmation)?;
    approve_prepare_identity(
        store,
        intent_id,
        confirmation,
        trusted_checks_confirmation,
        Some(identity),
    )
}
fn confirm_runtime_identity(
    identity: &super::runner::RuntimeIdentity,
    expected: &str,
    confirmation: &str,
) -> Result<()> {
    let fingerprint = identity.fingerprint()?;
    if fingerprint != expected || confirmation != format!("TRUST RUNTIME {}", prefix(&fingerprint)?)
    {
        return Err(
            "Explicit exact installed runtime trust required; review current identity".into(),
        );
    }
    Ok(())
}
fn approve_prepare_identity(
    store: &Store,
    intent_id: &str,
    confirmation: &str,
    trusted_checks_confirmation: Option<&str>,
    runtime_identity: Option<super::runner::RuntimeIdentity>,
) -> Result<String> {
    let pre = prefix(intent_id)?;
    if confirmation != format!("PREPARE UPGRADES {pre}") {
        return Err("Explicit local resolver consent required".into());
    }
    let trusted = match trusted_checks_confirmation {
        None => false,
        Some(s) if s == format!("RUN TRUSTED CHECKS {pre}") => true,
        _ => return Err("Separate trusted project check consent mismatch".into()),
    };
    let plan = fresh(store, intent_id, true)?;
    let now = approval::now_ms()?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "Secure resolver consent nonce unavailable")?;
    let receipt = PrepareReceipt {
        schema: SCHEMA,
        intent_id: intent_id.into(),
        project: plan.project.clone(),
        issued_at_ms: now,
        expires_at_ms: plan.expires_at_ms,
        trusted_checks: trusted,
        runtime_identity,
        nonce: random.iter().map(|b| format!("{b:02x}")).collect(),
    };
    store.put(UPGRADE_PREPARE_RECEIPTS, &receipt)
}
fn receipt(store: &Store, id: &str, check_time: bool) -> Result<(Intent, PrepareReceipt)> {
    let r: PrepareReceipt = store.get(UPGRADE_PREPARE_RECEIPTS, id)?;
    let p = fresh(store, &r.intent_id, check_time)?;
    if r.schema != SCHEMA
        || r.runtime_identity
            .as_ref()
            .is_some_and(|identity| identity.adapter != p.target.adapter)
        || r.project != p.project
        || r.expires_at_ms != p.expires_at_ms
        || r.issued_at_ms < p.created_at_ms
        || r.issued_at_ms >= r.expires_at_ms
        || r.nonce.len() != 32
        || !r
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || (check_time && !(r.issued_at_ms..r.expires_at_ms).contains(&approval::now_ms()?))
    {
        return Err("Invalid or expired resolver consent".into());
    }
    Ok((p, r))
}
/// Consume before any metadata lookup or resolver invocation. No caller may
/// substitute additional names, managers, project IDs or targets.
pub struct ConsumedPreparation {
    pub intent: Intent,
    pub receipt: PrepareReceipt,
    pub binding: IntentBinding,
    _lease: crate::state::FileLease,
}
pub fn consume_prepare(store: &Store, receipt_id: &str) -> Result<ConsumedPreparation> {
    let (p, r) = receipt(store, receipt_id, true)?;
    let lease = store.operation_lease("projects", &p.project.id)?;
    let (verified, rv) = receipt(store, receipt_id, true)?;
    if p != verified || r != rv {
        return Err("Resolver consent changed".into());
    }
    store.consume_upgrade_prepare(receipt_id)?;
    let b = IntentBinding {
        intent_id: r.intent_id.clone(),
        receipt_id: receipt_id.into(),
        project: p.project.clone(),
    };
    Ok(ConsumedPreparation {
        intent: p,
        receipt: r,
        binding: b,
        _lease: lease,
    })
}
/// A completed prepared/validated review remains tied to its exact original
/// intent and saved project registration. No execution authorization here.
pub fn verify_consumed(store: &Store, b: &IntentBinding) -> Result<Intent> {
    let (p, r) = receipt(store, &b.receipt_id, false)?;
    if r.intent_id != b.intent_id || r.project != b.project || p.project != b.project {
        return Err("Resolver consent binding changed".into());
    }
    store.verify_upgrade_prepare_consumed(&b.receipt_id)?;
    Ok(p)
}

pub(super) fn require_runtime_binding(
    store: &Store,
    b: &IntentBinding,
    fingerprint: &str,
    version: &str,
) -> Result<()> {
    let r: PrepareReceipt = store.get(UPGRADE_PREPARE_RECEIPTS, &b.receipt_id)?;
    let runtime = r
        .runtime_identity
        .as_ref()
        .ok_or("Missing exact installed runtime trust receipt")?;
    if r.intent_id != b.intent_id
        || r.project != b.project
        || runtime.expected_version != version
        || runtime.fingerprint()? != fingerprint
        || !r.trusted_checks
    {
        return Err("Runtime validation does not match exact approved runtime identity".into());
    }
    store.verify_upgrade_prepare_consumed(&b.receipt_id)
}
/// Recheck the precise installed runtime at the pre-apply boundary. Recovery
/// deliberately does not call this; recovering original bytes must remain
/// possible if the installed runtime has vanished or changed.
pub(super) fn require_current_runtime(
    store: &Store,
    b: &IntentBinding,
    fingerprint: &str,
    version: &str,
) -> Result<()> {
    require_runtime_binding(store, b, fingerprint, version)?;
    let plan = verify_consumed(store, b)?;
    let current = super::runner::preview_for_intent(&plan)?;
    if current.fingerprint()? != fingerprint || current.expected_version != version {
        return Err("Installed runtime changed after validation; recheck and explicitly approve current identity".into());
    }
    Ok(())
}
pub(super) fn require_trusted_checks(store: &Store, b: &IntentBinding) -> Result<()> {
    let r: PrepareReceipt = store.get(UPGRADE_PREPARE_RECEIPTS, &b.receipt_id)?;
    if r.intent_id != b.intent_id || r.project != b.project || !r.trusted_checks {
        return Err("Separate trusted project checks were not authorized".into());
    }
    store.verify_upgrade_prepare_consumed(&b.receipt_id)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scan::Metadata,
        upgrade::{self, Proofs},
        upgrade_pnpm,
    };
    use std::{fs, path::Path};
    #[test]
    fn signed_prepare_intent_exact_public_scope_consumption_and_project_revocation() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24");
        let m = fs::read(root.join("pnpm9/before-manifest.json")).unwrap();
        let l = fs::read(root.join("pnpm9/before-pnpm-lock.yaml")).unwrap();
        let nm = fs::read(root.join("pnpm9/after-manifest.json")).unwrap();
        let nl = fs::read(root.join("pnpm9/after-pnpm-lock.yaml")).unwrap();
        let catalog: upgrade_pnpm::Catalog =
            serde_json::from_slice(&fs::read(root.join("proofs.json")).unwrap()).unwrap();
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        fs::create_dir(&repo).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Fixture"],
            vec!["config", "user.email", "fixture@example.invalid"],
            vec!["config", "core.autocrlf", "false"],
        ] {
            crate::repository::git(&repo, &args).unwrap();
        }
        fs::write(repo.join("package.json"), &m).unwrap();
        fs::write(repo.join("pnpm-lock.yaml"), &l).unwrap();
        crate::repository::git(&repo, &["add", "package.json", "pnpm-lock.yaml"]).unwrap();
        crate::repository::git(&repo, &["commit", "-m", "public synthetic fixture"]).unwrap();
        let store = Store::new(&t.path().join("state")).unwrap();
        let input = project::Input {
            id: "fixture".into(),
            name: "Fixture".into(),
            repo: repo.clone(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: true,
            allowed_scopes: vec!["is-number".into(), "escape-string-regexp".into()],
            public_composer_packages: vec![],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: None,
        };
        project::save(&store, input, false, "REGISTER PROJECT fixture").unwrap();
        let fetch = |n: &str| match n {
            "is-number" => Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: Some("synthetic public fixture".into()),
            }),
            "escape-string-regexp" => Ok(Metadata {
                versions: vec!["4.0.0".into()],
                latest: Some("4.0.0".into()),
                source: Some("synthetic public fixture".into()),
            }),
            _ => panic!("Unexpected fixture registry lookup"),
        };
        let (scan_id, _) = project::scan_with_raw(&store, "fixture", Some("main"), &fetch).unwrap();
        let sel = [Selection {
            id: "dependencies:is-number".into(),
            target: Some("7.0.0".into()),
        }];
        let wrong = [Selection {
            id: "dependencies:is-number".into(),
            target: Some("9.9.9".into()),
        }];
        assert!(record_intent(&store, &scan_id, Adapter::PnpmV9, &wrong).is_err());
        assert!(record_intent(&store, &scan_id, Adapter::YarnClassic, &sel).is_err());
        let (id, p) = record_intent(&store, &scan_id, Adapter::PnpmV9, &sel).unwrap();
        assert!(runtime_preview(&store, "wrong-project", &id).is_err());
        let inert = approve_prepare(
            &store,
            &id,
            &format!("PREPARE UPGRADES {}", &id[..12]),
            None,
        )
        .unwrap();
        let err = super::super::runner::resolve_installed(&store, &inert)
            .err()
            .expect("inert receipt must refuse actual execution");
        assert!(
            err.to_string()
                .contains("Explicit installed runtime trust required")
        );
        assert_eq!(
            p.public_versions
                .iter()
                .map(|v| format!("{}@{}", v.name, v.version))
                .collect::<Vec<_>>(),
            [
                "escape-string-regexp@4.0.0",
                "is-number@6.0.0",
                "is-number@7.0.0"
            ]
        );
        assert!(approve_prepare(&store, &id, "no", None).is_err());
        assert!(
            approve_prepare(
                &store,
                &id,
                &format!("PREPARE UPGRADES {}", &id[..12]),
                Some("no")
            )
            .is_err()
        );
        // Verify real runtime binding in the signed receipt using a descriptor
        // that is only synthetic, never a trusted actual executable. No process
        // or network can be launched by this test.
        let synthetic = super::super::runner::RuntimeIdentity {
            adapter: Adapter::PnpmV9,
            expected_version: "9.15.9".into(),
            executable: t.path().join("never-executed"),
            executable_sha256: "2".repeat(64),
            entry: None,
            entry_sha256: None,
            bundle_root: None,
            bundle_sha256: None,
            bundle_files: 0,
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            composer_runtime: None,
        };
        let fp = synthetic.fingerprint().unwrap();
        assert!(confirm_runtime_identity(&synthetic, &fp, "no").is_err());
        assert!(
            confirm_runtime_identity(
                &synthetic,
                &"3".repeat(64),
                &format!("TRUST RUNTIME {}", &fp[..12])
            )
            .is_err()
        );
        confirm_runtime_identity(&synthetic, &fp, &format!("TRUST RUNTIME {}", &fp[..12])).unwrap();
        let bound_rid = approve_prepare_identity(
            &store,
            &id,
            &format!("PREPARE UPGRADES {}", &id[..12]),
            Some(&format!("RUN TRUSTED CHECKS {}", &id[..12])),
            Some(synthetic.clone()),
        )
        .unwrap();
        let bound = consume_prepare(&store, &bound_rid).unwrap();
        assert_eq!(bound.receipt.runtime_identity, Some(synthetic));
        require_runtime_binding(&store, &bound.binding, &fp, "9.15.9").unwrap();
        assert!(
            require_runtime_binding(&store, &bound.binding, &"4".repeat(64), "9.15.9").is_err()
        );
        assert!(require_runtime_binding(&store, &bound.binding, &fp, "9.15.8").is_err());
        assert!(require_current_runtime(&store, &bound.binding, &fp, "9.15.9").is_err());
        drop(bound);
        let rid = approve_prepare(
            &store,
            &id,
            &format!("PREPARE UPGRADES {}", &id[..12]),
            Some(&format!("RUN TRUSTED CHECKS {}", &id[..12])),
        )
        .unwrap();
        let consumed = consume_prepare(&store, &rid).unwrap();
        assert!(consumed.receipt.trusted_checks);
        assert!(project::remove(&store, "fixture", "REMOVE PROJECT fixture").is_err());
        let (review_id, review) =
            upgrade::record_bound_review(&store, &consumed, &nm, &nl, Proofs::Pnpm(&catalog))
                .unwrap();
        assert!(review.intent.is_some());
        drop(consumed);
        assert!(consume_prepare(&store, &rid).is_err());
        assert_eq!(
            upgrade::verify_review(&store, &review_id, &nm, &nl, Proofs::Pnpm(&catalog)).unwrap(),
            review
        );
        let persisted = super::super::runner::fixture_persist(
            &store,
            review_id.clone(),
            review.clone(),
            nm.clone(),
            nl.clone(),
            catalog.clone(),
        )
        .unwrap();
        let opened = super::super::runner::open_prepared(&store, &persisted).unwrap();
        assert_eq!(opened.review_id, review_id);
        assert_eq!(opened.manifest, nm);
        let view = upgrade::prepared_view(&store, "fixture", "main", &persisted).unwrap();
        assert_eq!(view["candidateId"], persisted);
        assert_eq!(view["canApply"], false);
        assert!(view.get("manifest").is_none() && view.get("lock").is_none());
        assert!(upgrade::prepared_view(&store, "other", "main", &persisted).is_err());
        assert!(
            opened
                .approve_application(&store, "APPROVE CANDIDATE fake")
                .is_err()
        );
        let q = super::super::transaction::Qualification::fixture(&review, true, true);
        let candidate = super::super::transaction::Candidate {
            manifest: &nm,
            lock: &nl,
            proofs: Proofs::Pnpm(&catalog),
        };
        let fake_real = super::super::transaction::Qualification::verified_runner(
            &review,
            "9.15.9".into(),
            "1".repeat(64),
            vec!["frozen_install".into(), "test".into()],
            vec!["frozen_install".into(), "test".into()],
        )
        .unwrap();
        assert!(
            super::super::transaction::record_validation(
                &store, &review_id, &candidate, &fake_real
            )
            .is_err()
        );
        let v = super::super::transaction::record_validation(&store, &review_id, &candidate, &q)
            .unwrap();
        let receipt = super::super::transaction::approve_candidate(
            &store,
            &review_id,
            &v,
            &candidate,
            &q,
            &format!("APPROVE CANDIDATE {}", &v[..12]),
        )
        .unwrap();
        assert!(
            super::super::transaction::apply_candidate(
                &store,
                &receipt,
                &candidate,
                &q,
                &format!("APPLY CANDIDATE {}", &receipt[..12])
            )
            .is_err()
        );
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), nm);
        assert_eq!(fs::read(repo.join("pnpm-lock.yaml")).unwrap(), l);
        assert!(project::remove(&store, "fixture", "REMOVE PROJECT fixture").is_err());
        super::super::transaction::recover_candidate(
            &store,
            &receipt,
            &q,
            &format!("RECOVER CANDIDATE {}", &receipt[..12]),
        )
        .unwrap();
        project::remove(&store, "fixture", "REMOVE PROJECT fixture").unwrap();
        assert!(
            upgrade::verify_review(&store, &review_id, &nm, &nl, Proofs::Pnpm(&catalog)).is_err()
        );
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), m);
        assert_eq!(fs::read(repo.join("pnpm-lock.yaml")).unwrap(), l);
    }
}
