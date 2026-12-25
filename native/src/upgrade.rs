//! Versioned preparatory review binding for additional upgrade adapters.
//! Not an approval receipt or executable run. Existing npm state is separate.
use crate::{
    Result,
    alternative_node::upgrade as alternate,
    approval::Change,
    composer, composer_update,
    repository::{self, Scope},
    resolution::LockDelta,
    scan::{self, Digests},
    state::Store,
    upgrade_pnpm,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
mod berry;
pub mod intent;
pub mod runner;
pub mod transaction;
/// Release qualification is deliberately a source-controlled gate, not a user
/// flag. Actual manager fixtures and production UI acceptance must precede it.
pub(crate) fn adapter_enabled(adapter: Adapter) -> bool {
    match adapter {
        Adapter::PnpmV9
        | Adapter::ComposerRoot
        | Adapter::YarnClassic
        | Adapter::YarnBerry
        | Adapter::BunText => false,
    }
}
pub(crate) fn readiness() -> serde_json::Value {
    use serde_json::json;
    json!({"npm":{"state":"approval_available","reason":"Supported root npm lockfiles only; fresh clean report and explicit validation required."},
        "pnpm":{"state":"qualification_pending","reason":"Pinned Linux pnpm fixture passed; production source, host and approval qualification pending."},
        "yarn":{"state":"qualification_pending","reason":"Linux Classic and Berry fixtures passed; production source/archive and host approval qualification pending."},
        "bun":{"state":"qualification_pending","reason":"Pinned Linux Bun fixture passed; production source, host and approval qualification pending."},
        "composer":{"state":"report_only","reason":"Linux public PSR archive and frozen install fixture passed; production source retrieval and host approval qualification pending."},
        "nuget":{"state":"report_only","reason":"Synthetic restore passed; repository package signature/revocation proof remains unverified."}})
}
pub(crate) fn prepared_view(
    store: &Store,
    project_id: &str,
    candidate_id: &str,
) -> Result<serde_json::Value> {
    let candidate = runner::open_prepared(store, candidate_id)?;
    let binding = candidate
        .review
        .intent
        .as_ref()
        .ok_or("Unbound candidate")?;
    if binding.project.id != project_id {
        return Err("Candidate does not belong to selected project".into());
    }
    let (current, _) = crate::project::get(store, project_id)?;
    if current != binding.project {
        return Err("Project configuration changed; recheck".into());
    }
    Ok(
        serde_json::json!({"candidateId":candidate.id,"reviewId":candidate.review_id,
        "review":candidate.review,"status":candidate.status,"note":candidate.note,
        "validationId":candidate.validation_id,
        "canApply":adapter_enabled(candidate.review.target.adapter)&&candidate.validation_id.is_some()}),
    )
}

const REVIEWS: &str = crate::state::UPGRADE_REVIEWS;
const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Adapter {
    PnpmV9,
    ComposerRoot,
    YarnClassic,
    YarnBerry,
    BunText,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    adapter: Adapter,
    root: String,
    manifest_path: String,
    lock_path: String,
}
impl Target {
    fn for_adapter(adapter: Adapter) -> Self {
        let (manifest, lock) = match adapter {
            Adapter::PnpmV9 => ("package.json", "pnpm-lock.yaml"),
            Adapter::ComposerRoot => ("composer.json", "composer.lock"),
            Adapter::YarnClassic | Adapter::YarnBerry => ("package.json", "yarn.lock"),
            Adapter::BunText => ("package.json", "bun.lock"),
        };
        Self {
            adapter,
            root: ".".into(),
            manifest_path: manifest.into(),
            lock_path: lock.into(),
        }
    }
    #[cfg(test)]
    fn pnpm() -> Self {
        Self::for_adapter(Adapter::PnpmV9)
    }
}
#[derive(Clone, Copy)]
pub enum Proofs<'a> {
    Pnpm(&'a upgrade_pnpm::Catalog),
    Composer(&'a composer::FixtureCatalog),
    YarnClassic(&'a alternate::PublicProofs),
    YarnBerry(&'a berry::BerryBundle),
    BunText(&'a alternate::PublicProofs),
}
impl Proofs<'_> {
    fn adapter(self) -> Adapter {
        match self {
            Self::Pnpm(_) => Adapter::PnpmV9,
            Self::Composer(_) => Adapter::ComposerRoot,
            Self::YarnClassic(_) => Adapter::YarnClassic,
            Self::YarnBerry(_) => Adapter::YarnBerry,
            Self::BunText(_) => Adapter::BunText,
        }
    }
    fn digest(self) -> Result<String> {
        let len = match self {
            Self::Pnpm(p) | Self::Composer(p) => p.len(),
            Self::YarnClassic(p) | Self::BunText(p) => p.len(),
            Self::YarnBerry(p) => p.len(),
        };
        if len > 2000 {
            return Err("Public proof catalog exceeds supported size".into());
        }
        // Maps with tuple keys are encoded as ordered tuples instead of
        // joining keys ambiguously. Binding includes the selected adapter.
        let bytes = match self {
            Self::Pnpm(p) | Self::Composer(p) => serde_json::to_vec(&(self.adapter(), p))?,
            Self::YarnBerry(p) => {
                let mut bytes = b"branchmint-berry-proof-v1\0".to_vec();
                bytes.extend(p.encode()?);
                bytes
            }
            Self::YarnClassic(p) | Self::BunText(p) => serde_json::to_vec(&(
                self.adapter(),
                p.iter().map(|((n, v), e)| (n, v, e)).collect::<Vec<_>>(),
            ))?,
        };
        if bytes.len() > repository::LIMIT {
            return Err("Public proof catalog exceeds supported bytes".into());
        }
        Ok(scan::hash(&bytes))
    }
    fn verify(
        self,
        m: &[u8],
        l: &[u8],
        after_m: &[u8],
        after_l: &[u8],
        changes: &[Change],
    ) -> Result<Vec<LockDelta>> {
        match self {
            Self::Pnpm(p) => upgrade_pnpm::verify_pair(m, l, after_m, after_l, changes, p),
            Self::Composer(p) => composer_update::verify_pair(m, l, after_m, after_l, changes, p),
            Self::YarnBerry(p) => p.verify(m, l, after_m, after_l, changes),
            Self::YarnClassic(p) => {
                alternate::verify_pair(m, l, after_m, after_l, changes, alternate::Manager::Yarn, p)
            }
            Self::BunText(p) => {
                alternate::verify_pair(m, l, after_m, after_l, changes, alternate::Manager::Bun, p)
            }
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Review {
    schema: u32,
    target: Target,
    scope: Scope,
    source: Digests,
    candidate: Digests,
    proof_digest: String,
    changes: Vec<Change>,
    delta: Vec<LockDelta>,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intent: Option<intent::IntentBinding>,
}
fn pair(m: &[u8], l: &[u8]) -> Digests {
    Digests {
        manifest: scan::hash(m),
        lock: Some(scan::hash(l)),
    }
}
fn snapshot(repo: &Path, branch: &str, target: &Target) -> Result<(Scope, Vec<u8>, Vec<u8>)> {
    let scope = repository::scope(repo, branch)?;
    if scope.dirty || scope.checked_out.as_deref() != Some(branch) {
        return Err("Additional upgrade review requires clean checked-out local branch".into());
    }
    if *target != Target::for_adapter(target.adapter) {
        return Err("Unsupported adapter target".into());
    }
    let tree = repository::ManifestTree::discover(&scope, false)?;
    if !tree.warnings.is_empty()
        || !tree.nuget_projects.is_empty()
        || tree
            .npm_roots
            .iter()
            .chain(&tree.composer_roots)
            .any(|r| r != ".")
        || (target.adapter == Adapter::ComposerRoot && tree.composer_roots != ["."])
        || (target.adapter != Adapter::ComposerRoot && tree.npm_roots != ["."])
    {
        return Err(
            "Incomplete or ambiguous root inventory; nested scopes remain report-only".into(),
        );
    }
    let config_files: &[&str] = if target.adapter == Adapter::ComposerRoot {
        &["auth.json", ".auth.json", "composer.phar", ".composer"]
    } else {
        &[
            ".npmrc",
            "pnpm-workspace.yaml",
            ".pnpmfile.cjs",
            "pnpmfile.cjs",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "bun.lockb",
            ".yarnrc",
            ".yarnrc.yml",
            "bunfig.toml",
            ".yarn",
            ".pnp.cjs",
            ".pnp.js",
            ".pnp.loader.mjs",
        ]
    };
    let files = config_files
        .iter()
        .copied()
        .filter(|f| *f != target.lock_path)
        .collect::<Vec<_>>();
    // Batch fixed tracked config existence checks; never read config contents.
    let mut args = vec!["ls-tree", "-z", &scope.commit, "--"];
    args.extend(files.iter().copied());
    if !repository::git(&scope.repo, &args)?.is_empty() {
        return Err("Custom or conflicting package-manager files block upgrade".into());
    }
    for file in files {
        match std::fs::symlink_metadata(scope.repo.join(file)) {
            Ok(_) => return Err("Custom or conflicting package-manager files block upgrade".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut remaining = repository::MANIFEST_SCAN_BYTES;
    let m = tree
        .read(&scope, &target.manifest_path, false, &mut remaining)?
        .ok_or("Missing tracked root manifest")?;
    let l = tree
        .read(&scope, &target.lock_path, false, &mut remaining)?
        .ok_or("Missing tracked root lock")?;
    Ok((scope, m, l))
}
fn derive_review(
    repo: &Path,
    branch: &str,
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
    proofs: Proofs<'_>,
) -> Result<Review> {
    let target = Target::for_adapter(proofs.adapter());
    let (scope, m, l) = snapshot(repo, branch, &target)?;
    let mut changes = changes.to_vec();
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    let proof_digest = proofs.digest()?;
    let delta = proofs.verify(&m, &l, manifest, lock, &changes)?;
    Ok(Review {
        schema: SCHEMA,
        target,
        scope,
        source: pair(&m, &l),
        candidate: pair(manifest, lock),
        proof_digest,
        changes,
        delta,
        status: "blocked_runtime_unqualified".into(),
        intent: None,
    })
}
/// Internal preparatory review; proof must originate from separately authorized
/// independent metadata, never the project, before future runtime activation.
pub fn record_review(
    store: &Store,
    repo: &Path,
    branch: &str,
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
    proofs: Proofs<'_>,
) -> Result<(String, Review)> {
    let review = derive_review(repo, branch, manifest, lock, changes, proofs)?;
    let id = store.put(REVIEWS, &review)?;
    Ok((id, review))
}
/// Bind a candidate pair to its exact consumed local resolver intent and project registration.
pub fn record_bound_review(
    store: &Store,
    consumed: &intent::ConsumedPreparation,
    manifest: &[u8],
    lock: &[u8],
    proofs: Proofs<'_>,
) -> Result<(String, Review)> {
    let plan = intent::verify_consumed(store, &consumed.binding)?;
    if plan != consumed.intent || plan.target.adapter != proofs.adapter() {
        return Err("Resolved adapter or local preparation binding differs".into());
    }
    let mut review = derive_review(
        &plan.scope.repo,
        &plan.scope.branch,
        manifest,
        lock,
        &plan.changes,
        proofs,
    )?;
    if review.target != plan.target || review.scope != plan.scope || review.source != plan.source {
        return Err("Prepared candidate no longer targets exact intent".into());
    }
    review.intent = Some(consumed.binding.clone());
    let id = store.put(REVIEWS, &review)?;
    Ok((id, review))
}
pub fn verify_review(
    store: &Store,
    id: &str,
    manifest: &[u8],
    lock: &[u8],
    proofs: Proofs<'_>,
) -> Result<Review> {
    let saved: Review = store.get(REVIEWS, id)?;
    if saved.target.adapter != proofs.adapter() {
        return Err("Proof belongs to a different adapter".into());
    }
    let mut current = derive_review(
        &saved.scope.repo,
        &saved.scope.branch,
        manifest,
        lock,
        &saved.changes,
        proofs,
    )?;
    if let Some(binding) = saved.intent.as_ref() {
        let plan = intent::verify_consumed(store, binding)?;
        if plan.target != current.target
            || plan.scope != current.scope
            || plan.source != current.source
            || plan.changes != current.changes
        {
            return Err("Prepared candidate intent or project changed".into());
        }
        current.intent = Some(binding.clone());
    }
    if saved != current {
        return Err("Additional upgrade review binding changed".into());
    }
    Ok(saved)
}
pub fn record_pnpm_review(
    store: &Store,
    repo: &Path,
    branch: &str,
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
    catalog: &upgrade_pnpm::Catalog,
) -> Result<(String, Review)> {
    record_review(
        store,
        repo,
        branch,
        manifest,
        lock,
        changes,
        Proofs::Pnpm(catalog),
    )
}
pub fn verify_pnpm_review(
    store: &Store,
    id: &str,
    manifest: &[u8],
    lock: &[u8],
    catalog: &upgrade_pnpm::Catalog,
) -> Result<Review> {
    verify_review(store, id, manifest, lock, Proofs::Pnpm(catalog))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Original,
    Candidate,
    Unrelated,
}
pub fn classify_file(before: &str, after: &str, current: &[u8]) -> FileState {
    let digest = scan::hash(current);
    if digest == before {
        FileState::Original
    } else if digest == after {
        FileState::Candidate
    } else {
        FileState::Unrelated
    }
}
/// Runtime controls are not yet qualified. Intentionally not an execution API.
pub fn require_qualified_adapter(_target: &Target) -> Result<()> {
    Err("Additional-manager execution is blocked until exact runtime, registry, validation and journal recovery are verified".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_refuses_unrelated_byte_pairs() {
        let before = scan::hash(b"old\r\n");
        let after = scan::hash(b"new\r\n");
        assert_eq!(
            classify_file(&before, &after, b"old\r\n"),
            FileState::Original
        );
        assert_eq!(
            classify_file(&before, &after, b"new\r\n"),
            FileState::Candidate
        );
        assert_eq!(
            classify_file(&before, &after, b"new\n"),
            FileState::Unrelated
        );
        assert!(require_qualified_adapter(&Target::pnpm()).is_err());
    }
}
