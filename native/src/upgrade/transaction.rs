//! Additional-manager transaction machinery. Production qualification requires
//! actual verified installed-runtime validation on a consumed bound intent.
//! Existing npm Plan/Receipt/Journal readers and public endpoints stay separate.
use super::{FileState, Proofs, REVIEWS, Review, SCHEMA, Target, classify_file, verify_review};
use crate::{
    Result, approval,
    repository::{self, Scope},
    scan::{self, Digests},
    state::{Store, UPGRADE_RECEIPTS, UPGRADE_VALIDATIONS},
    transaction::{lock_journal, read_regular, replace, stage},
};
use serde::{Deserialize, Serialize};
use std::fs;

const RECEIPT_MS: u64 = 30 * 60 * 1000;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpmCommandPlan {
    pub exact_version: String,
    pub resolve: Vec<&'static str>,
    pub install: Vec<&'static str>,
}
/// Descriptive argv only. Does not launch, install or authenticate an executable.
pub fn plan_pnpm_commands(pin: &str, observed_version: &str) -> Result<PnpmCommandPlan> {
    let version = pin
        .strip_prefix("pnpm@")
        .ok_or("Exact pnpm runtime pin required")?;
    let v = crate::npm::stable(version)
        .filter(|v| v.major == 9 && v.to_string() == version)
        .ok_or("Only canonical pnpm v9 runtime pins are supported")?;
    if observed_version != v.to_string() {
        return Err(
            "Installed pnpm version does not match project pin; no Corepack bootstrap".into(),
        );
    }
    let controls = [
        "--ignore-scripts",
        "--ignore-pnpmfile",
        "--registry=https://registry.npmjs.org/",
        "--reporter=append-only",
    ];
    Ok(PnpmCommandPlan {
        exact_version: version.into(),
        resolve: ["install", "--lockfile-only"]
            .into_iter()
            .chain(controls)
            .collect(),
        install: ["install", "--frozen-lockfile"]
            .into_iter()
            .chain(controls)
            .collect(),
    })
}

/// Future real runtime qualification must be constructed only by a verified
/// resolver/validator. This type is neither deserializable nor user constructible.
/// Synthetic fixture construction exists only in unit tests.
#[cfg(test)]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LocalComposerProof {
    pub mode: String,
    pub evidence_id: String,
    pub evidence_sha256: String,
}

pub struct Qualification {
    review_identity: String,
    target: Target,
    source: Digests,
    candidate: Digests,
    runtime_version: String,
    baseline_passed: bool,
    updated_passed: bool,
    runtime_fingerprint: Option<String>,
    archive_proof_digest: Option<String>,
    #[cfg(test)]
    local_composer_proof: Option<LocalComposerProof>,
    baseline_checks: Vec<String>,
    updated_checks: Vec<String>,
    #[cfg(test)]
    interrupt_after_first: bool,
}
fn review_identity(review: &Review) -> Result<String> {
    Ok(scan::hash(&serde_json::to_vec(review)?))
}
impl Qualification {
    #[cfg(test)]
    pub(super) fn fixture(review: &Review, passed: bool, interrupt: bool) -> Self {
        Self {
            review_identity: review_identity(review).expect("fixture review encodes"),
            target: review.target.clone(),
            source: review.source.clone(),
            candidate: review.candidate.clone(),
            runtime_version: format!("fixture-{:?}", review.target.adapter),
            baseline_passed: passed,
            updated_passed: passed,
            runtime_fingerprint: None,
            archive_proof_digest: None,
            local_composer_proof: None,
            baseline_checks: vec![],
            updated_checks: vec![],
            interrupt_after_first: interrupt,
        }
    }
    pub(super) fn verified_runner(
        review: &Review,
        runtime_version: String,
        fingerprint: String,
        baseline: Vec<String>,
        updated: Vec<String>,
    ) -> Result<Self> {
        Self::verified_runner_with_archive(
            review,
            runtime_version,
            fingerprint,
            baseline,
            updated,
            None,
        )
    }
    #[cfg(test)]
    pub(super) fn verified_composer_runner(
        review: &Review,
        runtime_version: String,
        fingerprint: String,
        baseline: Vec<String>,
        updated: Vec<String>,
        archive_proof_digest: String,
    ) -> Result<Self> {
        Self::verified_runner_with_archive(
            review,
            runtime_version,
            fingerprint,
            baseline,
            updated,
            Some(archive_proof_digest),
        )
    }
    pub(super) fn archive_proof_digest(&self) -> Option<&str> {
        self.archive_proof_digest.as_deref()
    }
    #[cfg(test)]
    pub(super) fn interrupt_for_fixture(mut self) -> Self {
        self.interrupt_after_first = true;
        self
    }
    fn verified_runner_with_archive(
        review: &Review,
        runtime_version: String,
        fingerprint: String,
        baseline: Vec<String>,
        updated: Vec<String>,
        archive_proof_digest: Option<String>,
    ) -> Result<Self> {
        let valid = fingerprint.len() == 64
            && fingerprint
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        let unique = baseline
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == baseline.len();
        let archive_valid = match review.target.adapter {
            super::Adapter::ComposerRoot => archive_proof_digest.as_ref().is_some_and(|d| {
                d.len() == 64
                    && d.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }),
            _ => archive_proof_digest.is_none(),
        };
        if review.intent.is_none()
            || !archive_valid
            || runtime_version.is_empty()
            || runtime_version.starts_with("fixture-")
            || !valid
            || baseline != updated
            || !unique
            || baseline.len() < 2
            || baseline.len() > 5
            || baseline.first().map(String::as_str) != Some("frozen_install")
            || baseline
                .iter()
                .skip(1)
                .any(|n| !["test", "typecheck", "lint", "build"].contains(&n.as_str()))
        {
            return Err(
                "Complete real installed-runtime baseline/candidate validation required".into(),
            );
        }
        Ok(Self {
            review_identity: review_identity(review)?,
            target: review.target.clone(),
            source: review.source.clone(),
            candidate: review.candidate.clone(),
            runtime_version,
            baseline_passed: true,
            updated_passed: true,
            runtime_fingerprint: Some(fingerprint),
            archive_proof_digest,
            #[cfg(test)]
            local_composer_proof: None,
            baseline_checks: baseline,
            updated_checks: updated,
            #[cfg(test)]
            interrupt_after_first: false,
        })
    }
    #[cfg(test)]
    pub(crate) fn verified_local_composer_fixture(
        store: &Store,
        review: &Review,
        fingerprint: String,
        proof: LocalComposerProof,
    ) -> Result<Self> {
        super::runner::composer_fixture::local_native::high_level::verify_evidence(
            store,
            review,
            &fingerprint,
            &proof,
        )?;
        // Separate fixture-only path: no archive digest, no change to strict constructor.
        Ok(Self {
            review_identity: review_identity(review)?,
            target: review.target.clone(),
            source: review.source.clone(),
            candidate: review.candidate.clone(),
            runtime_version: "2.11.4".into(),
            baseline_passed: true,
            updated_passed: true,
            runtime_fingerprint: Some(fingerprint),
            archive_proof_digest: None,
            local_composer_proof: Some(proof),
            baseline_checks: vec!["frozen_install".into(), "test".into()],
            updated_checks: vec!["frozen_install".into(), "test".into()],
            interrupt_after_first: false,
        })
    }
    fn matches_validation(&self, validation: &Validation) -> bool {
        #[cfg(test)]
        if self.local_composer_proof != validation.local_composer_proof {
            return false;
        }
        validation.runtime_version == self.runtime_version
            && validation.runtime_fingerprint == self.runtime_fingerprint
            && validation.archive_proof_digest == self.archive_proof_digest
            && validation.baseline_checks == self.baseline_checks
            && validation.updated_checks == self.updated_checks
    }
    fn restore_real(_store: &Store, review: &Review, v: &Validation) -> Result<Self> {
        #[cfg(test)]
        if let Some(proof) = v.local_composer_proof.clone() {
            if v.archive_proof_digest.is_some() {
                return Err("Local and archive proof modes cannot coexist".into());
            }
            let qualified = Self::verified_local_composer_fixture(
                _store,
                review,
                v.runtime_fingerprint
                    .clone()
                    .ok_or("Missing local runtime fingerprint")?,
                proof,
            )?;
            if !qualified.matches_validation(v) {
                return Err("Local qualification differs from signed validation".into());
            }
            return Ok(qualified);
        }
        Self::verified_runner_with_archive(
            review,
            v.runtime_version.clone(),
            v.runtime_fingerprint
                .clone()
                .ok_or("Actual runtime fingerprint required; fixture validation cannot activate")?,
            v.baseline_checks.clone(),
            v.updated_checks.clone(),
            v.archive_proof_digest.clone(),
        )
    }

    fn matches(&self, review: &Review) -> bool {
        review_identity(review).is_ok_and(|id| id == self.review_identity)
            && self.target == review.target
            && self.source == review.source
            && self.candidate == review.candidate
            && self.baseline_passed
            && self.updated_passed
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Validation {
    schema: u32,
    review_id: String,
    target: Target,
    source: Digests,
    candidate: Digests,
    runtime_version: String,
    baseline_passed: bool,
    updated_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_proof_digest: Option<String>,
    #[cfg(test)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_composer_proof: Option<LocalComposerProof>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    baseline_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    updated_checks: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    schema: u32,
    review_id: String,
    validation_id: String,
    candidate: Digests,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    token: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FilePair {
    path: String,
    before: String,
    after: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    schema: u32,
    review_id: String,
    validation_id: String,
    receipt_id: String,
    target: Target,
    scope: Scope,
    nonce: String,
    files: [FilePair; 2],
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outcome {
    schema: u32,
    journal_id: String,
    receipt_id: String,
    status: String,
}
fn id_prefix(id: &str) -> Result<&str> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid signed review identifier".into());
    }
    Ok(&id[..12])
}
fn random_nonce() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| "Cannot generate approval nonce")?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}
pub(crate) fn ensure_worktree_clear(
    store: &Store,
    worktree: &std::path::Path,
    tokens: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    for id in store.artifact_ids(UPGRADE_RECEIPTS)? {
        let r: Receipt = store.get(UPGRADE_RECEIPTS, &id)?;
        if !tokens.remove(&r.token) {
            continue;
        }
        let candidate: Review = store.get(REVIEWS, &r.review_id)?;
        if candidate.scope.repo != worktree {
            continue;
        }
        let (journal_id, _) = checked_journal(store, &id, &r, &candidate)?;
        let outcome: Outcome = store
            .open_journal(&r.token, "outcome")?
            .ok_or("Unresolved additional upgrade journal; recover before another apply")?
            .1;
        if outcome.schema != SCHEMA
            || outcome.journal_id != journal_id
            || outcome.receipt_id != id
            || !matches!(outcome.status.as_str(), "applied" | "rolled_back")
        {
            return Err("Invalid previous additional upgrade outcome".into());
        }
    }
    Ok(())
}
fn target_paths(t: &Target) -> Result<[&str; 2]> {
    // Extend only by explicit reviewed adapter/root schema, never arbitrary paths.
    if *t != Target::for_adapter(t.adapter) {
        return Err("Unsupported upgrade file target".into());
    }
    Ok([&t.manifest_path, &t.lock_path])
}
fn signed_validation(
    store: &Store,
    review_id: &str,
    validation_id: &str,
    review: &Review,
) -> Result<Validation> {
    let validation: Validation = store.get(UPGRADE_VALIDATIONS, validation_id)?;
    if validation.schema != SCHEMA
        || validation.review_id != review_id
        || validation.target != review.target
        || validation.source != review.source
        || validation.candidate != review.candidate
        || !validation.baseline_passed
        || !validation.updated_passed
    {
        return Err("Validation does not bind the exact reviewed candidate and baseline".into());
    }
    #[cfg(test)]
    if let Some(proof) = validation.local_composer_proof.as_ref() {
        if validation.archive_proof_digest.is_some() {
            return Err("Local and archive proof modes cannot coexist".into());
        }
        super::runner::composer_fixture::local_native::high_level::verify_evidence(
            store,
            review,
            validation
                .runtime_fingerprint
                .as_deref()
                .ok_or("Missing local runtime fingerprint")?,
            proof,
        )?;
    }
    if let Some(fingerprint) = validation.runtime_fingerprint.as_deref() {
        let binding = review
            .intent
            .as_ref()
            .ok_or("Runtime validation has no bound preparation intent")?;
        super::intent::require_runtime_binding(
            store,
            binding,
            fingerprint,
            &validation.runtime_version,
        )?;
    }
    Ok(validation)
}
pub struct Candidate<'a> {
    pub manifest: &'a [u8],
    pub lock: &'a [u8],
    pub proofs: Proofs<'a>,
}
pub fn record_validation(
    store: &Store,
    review_id: &str,
    input: &Candidate<'_>,
    qualified: &Qualification,
) -> Result<String> {
    let review = verify_review(store, review_id, input.manifest, input.lock, input.proofs)?;
    if let Some(binding) = review.intent.as_ref() {
        super::intent::require_trusted_checks(store, binding)?;
    }
    if !qualified.matches(&review) {
        return Err("Independent trusted baseline and candidate validation required".into());
    }
    if let Some(fingerprint) = qualified.runtime_fingerprint.as_deref() {
        let binding = review
            .intent
            .as_ref()
            .ok_or("Runtime validation has no bound preparation intent")?;
        super::intent::require_runtime_binding(
            store,
            binding,
            fingerprint,
            &qualified.runtime_version,
        )?;
    }
    #[cfg(test)]
    if let Some(proof) = qualified.local_composer_proof.as_ref() {
        if qualified.archive_proof_digest.is_some() {
            return Err("Local and archive proof modes cannot coexist".into());
        }
        super::runner::composer_fixture::local_native::high_level::verify_evidence(
            store,
            &review,
            qualified
                .runtime_fingerprint
                .as_deref()
                .ok_or("Missing local runtime fingerprint")?,
            proof,
        )?;
    }
    store.put(
        UPGRADE_VALIDATIONS,
        &Validation {
            schema: SCHEMA,
            review_id: review_id.into(),
            target: review.target.clone(),
            source: review.source.clone(),
            candidate: review.candidate.clone(),
            runtime_version: qualified.runtime_version.clone(),
            baseline_passed: true,
            updated_passed: true,
            runtime_fingerprint: qualified.runtime_fingerprint.clone(),
            archive_proof_digest: qualified.archive_proof_digest.clone(),
            #[cfg(test)]
            local_composer_proof: qualified.local_composer_proof.clone(),
            baseline_checks: qualified.baseline_checks.clone(),
            updated_checks: qualified.updated_checks.clone(),
        },
    )
}
pub fn approve_candidate(
    store: &Store,
    review_id: &str,
    validation_id: &str,
    input: &Candidate<'_>,
    qualified: &Qualification,
    confirmation: &str,
) -> Result<String> {
    if confirmation != format!("APPROVE CANDIDATE {}", id_prefix(validation_id)?) {
        return Err("Exact candidate approval required".into());
    }
    let review = verify_review(store, review_id, input.manifest, input.lock, input.proofs)?;
    let validation = signed_validation(store, review_id, validation_id, &review)?;
    if !qualified.matches(&review) || !qualified.matches_validation(&validation) {
        return Err("Runtime qualification mismatch".into());
    }
    if let Some(fingerprint) = validation.runtime_fingerprint.as_deref() {
        let binding = review
            .intent
            .as_ref()
            .ok_or("Missing bound runtime approval")?;
        super::intent::require_current_runtime(
            store,
            binding,
            fingerprint,
            &validation.runtime_version,
        )?;
    }
    let issued = approval::now_ms()?;
    let (token, _) = store.create_run_directory()?;
    let receipt = Receipt {
        schema: SCHEMA,
        review_id: review_id.into(),
        validation_id: validation_id.into(),
        candidate: review.candidate.clone(),
        nonce: random_nonce()?,
        issued_at_ms: issued,
        expires_at_ms: issued + RECEIPT_MS,
        token,
    };
    store.put(UPGRADE_RECEIPTS, &receipt)
}
fn verify_receipt(
    store: &Store,
    id: &str,
    check_time: bool,
) -> Result<(Receipt, Review, Validation)> {
    let receipt: Receipt = store.get(UPGRADE_RECEIPTS, id)?;
    let review: Review = store.get(REVIEWS, &receipt.review_id)?;
    let validation = signed_validation(store, &receipt.review_id, &receipt.validation_id, &review)?;
    if receipt.schema != SCHEMA
        || review.schema != SCHEMA
        || receipt.candidate != review.candidate
        || receipt.issued_at_ms > receipt.expires_at_ms
        || receipt.expires_at_ms - receipt.issued_at_ms != RECEIPT_MS
        || (check_time
            && !(receipt.issued_at_ms..receipt.expires_at_ms).contains(&approval::now_ms()?))
        || receipt.nonce.len() != 32
        || !receipt
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid or expired exact candidate approval".into());
    }
    target_paths(&review.target)?;
    Ok((receipt, review, validation))
}
/// A missing branch index may not silently ignore older signed receipts.
pub(super) fn legacy_receipt_exists_for_branch(
    store: &Store,
    project_id: &str,
    branch: &str,
) -> Result<bool> {
    let ids = store.artifact_ids(UPGRADE_RECEIPTS)?;
    if ids.len() > 4096 {
        return Err("Application receipt inventory exceeds review bound".into());
    }
    for id in ids {
        let (_, review, _) = verify_receipt(store, &id, false)?;
        if review.scope.branch == branch
            && review
                .intent
                .as_ref()
                .is_some_and(|b| b.project.id == project_id)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Enumerate signed receipts for the exact preparation intent. A corrupt or
/// ambiguous receipt inventory must block retirement, not be treated as absent.
pub(super) fn portal_receipts_for_intent(
    store: &Store,
    intent_id: &str,
    project: &crate::project::Binding,
    branch: &str,
    checked_now: u64,
) -> Result<Vec<(String, String, String, &'static str)>> {
    let ids = store.artifact_ids(UPGRADE_RECEIPTS)?;
    if ids.len() > 4096 {
        return Err("Application receipt inventory exceeds review bound".into());
    }
    let mut found = Vec::new();
    for id in ids {
        let (receipt, review, _) = verify_receipt(store, &id, false)?;
        let Some(binding) = review.intent.as_ref() else {
            continue;
        };
        if binding.intent_id != intent_id {
            continue;
        }
        if &binding.project != project || review.scope.branch != branch {
            return Err("Signed receipt scope mismatch".into());
        }
        let status = portal_receipt_status_at(
            store,
            &project.id,
            branch,
            &receipt.review_id,
            &receipt.validation_id,
            &id,
            Some(checked_now),
        )?;
        found.push((id, receipt.review_id, receipt.validation_id, status));
    }
    Ok(found)
}

fn unconsumed_receipt_phase(
    issued: u64,
    expires: u64,
    now: u64,
    has_journal: bool,
) -> Result<&'static str> {
    if has_journal {
        return Err("Unconsumed approval has unexpected application journal".into());
    }
    if now < issued || expires <= issued {
        return Err("Verified receipt expiry unavailable; check system clock".into());
    }
    Ok(if now < expires { "approved" } else { "expired" })
}

/// Read durable signed application phase without current runtime or source freshness.
/// This never authorizes a write; recovery checks exact original scope.
pub(super) fn portal_receipt_status(
    store: &Store,
    project_id: &str,
    branch: &str,
    review_id: &str,
    validation_id: &str,
    receipt_id: &str,
) -> Result<&'static str> {
    // Historical consumed recovery does not need to read the wall-clock.
    portal_receipt_status_at(
        store,
        project_id,
        branch,
        review_id,
        validation_id,
        receipt_id,
        None,
    )
}

fn portal_receipt_status_at(
    store: &Store,
    project_id: &str,
    branch: &str,
    review_id: &str,
    validation_id: &str,
    receipt_id: &str,
    checked_now: Option<u64>,
) -> Result<&'static str> {
    let (r, review, _) = verify_receipt(store, receipt_id, false)?;
    if r.review_id != review_id
        || r.validation_id != validation_id
        || review.scope.branch != branch
        || review.intent.as_ref().map(|b| b.project.id.as_str()) != Some(project_id)
    {
        return Err("Approval belongs to a different reviewed project, branch or candidate".into());
    }
    if !store.upgrade_receipt_consumed(receipt_id)? {
        return unconsumed_receipt_phase(
            r.issued_at_ms,
            r.expires_at_ms,
            match checked_now {
                Some(now) => now,
                None => approval::now_ms()?,
            },
            store.journal_exists(&r.token)?,
        );
    }
    // Core seals the journal before writing either target file.
    // An absent/unsealed journal cannot authorize replay or recovery.
    if !store.journal_exists(&r.token)? {
        return Ok("consumed_unsealed");
    }
    if store
        .open_journal::<Journal>(&r.token, "journal")?
        .is_none()
    {
        return Ok("consumed_unsealed");
    }
    let (journal_id, _) = checked_journal(store, receipt_id, &r, &review)?;
    let Some((_, outcome)) = store.open_journal::<Outcome>(&r.token, "outcome")? else {
        return Ok("recovery_required");
    };
    if outcome.schema != SCHEMA
        || outcome.journal_id != journal_id
        || outcome.receipt_id != receipt_id
    {
        return Err("Invalid signed recovery outcome".into());
    }
    match outcome.status.as_str() {
        "applied" => Ok("applied_local"),
        "rolled_back" => Ok("rolled_back"),
        _ => Err("Unknown signed recovery outcome".into()),
    }
}
fn temporary(j: &Journal, n: usize, recovery: bool) -> String {
    format!(
        ".branchmint-v1-{}-{}{}",
        j.nonce,
        if recovery { "restore-" } else { "" },
        n
    )
}
fn backup(n: usize, after: bool) -> String {
    format!(
        "{}.{}",
        if n == 0 { "manifest" } else { "lock" },
        if after { "after" } else { "before" }
    )
}
fn check_scope(j: &Journal) -> Result<()> {
    let s = repository::scope(&j.scope.repo, &j.scope.branch)?;
    if s.repo != j.scope.repo
        || s.commit != j.scope.commit
        || s.reference != j.scope.reference
        || s.checked_out.as_deref() != Some(j.scope.branch.as_str())
    {
        return Err("Recovery requires exact original selected branch/worktree/commit".into());
    }
    let status = String::from_utf8(repository::git(
        &s.repo,
        &["status", "--porcelain", "-z", "--untracked-files=all"],
    )?)?;
    for item in status.split_terminator('\0') {
        if item
            .strip_prefix(" M ")
            .is_some_and(|p| j.files.iter().any(|f| f.path == p))
        {
            continue;
        }
        if item.strip_prefix("?? ").is_some_and(|p| {
            (0..2).any(|n| p == temporary(j, n, false) || p == temporary(j, n, true))
        }) {
            continue;
        }
        return Err("Unrelated, staged or unexpected file change blocks transaction".into());
    }
    Ok(())
}
fn read_backup(store: &Store, r: &Receipt, j: &Journal, n: usize, after: bool) -> Result<Vec<u8>> {
    let bytes = store.read_journal_file(&r.token, &backup(n, after))?;
    let expected = if after {
        &j.files[n].after
    } else {
        &j.files[n].before
    };
    if scan::hash(&bytes) != *expected {
        return Err("Recovery backup integrity mismatch".into());
    }
    Ok(bytes)
}
fn current(j: &Journal, n: usize) -> Result<FileState> {
    let f = &j.files[n];
    let state = classify_file(
        &f.before,
        &f.after,
        &read_regular(&j.scope.repo.join(&f.path))?,
    );
    if state == FileState::Unrelated {
        return Err("Unrelated file bytes; preserve and stop recovery".into());
    }
    Ok(state)
}
fn known_files(j: &Journal) -> Result<()> {
    check_scope(j)?;
    for n in 0..2 {
        current(j, n)?;
        for recovery in [false, true] {
            let path = j.scope.repo.join(temporary(j, n, recovery));
            if path.try_exists()? {
                let expected = if recovery {
                    &j.files[n].before
                } else {
                    &j.files[n].after
                };
                if scan::hash(&read_regular(&path)?) != *expected {
                    return Err("Unrecognized temporary file preserved".into());
                }
            }
        }
    }
    Ok(())
}
fn checked_journal(
    store: &Store,
    receipt_id: &str,
    r: &Receipt,
    review: &Review,
) -> Result<(String, Journal)> {
    let (id, j): (String, Journal) = store
        .open_journal(&r.token, "journal")?
        .ok_or("No complete signed recovery journal")?;
    let paths = target_paths(&review.target)?;
    let old_lock = review
        .source
        .lock
        .as_deref()
        .ok_or("Missing original lock digest")?;
    let new_lock = review
        .candidate
        .lock
        .as_deref()
        .ok_or("Missing candidate lock digest")?;
    if j.schema != SCHEMA
        || j.review_id != r.review_id
        || j.validation_id != r.validation_id
        || j.receipt_id != receipt_id
        || j.target != review.target
        || j.scope != review.scope
        || j.nonce != r.nonce
        || j.files[0].path != paths[0]
        || j.files[1].path != paths[1]
        || j.files[0].before != review.source.manifest
        || j.files[0].after != review.candidate.manifest
        || j.files[1].before != old_lock
        || j.files[1].after != new_lock
    {
        return Err("Journal is not bound to exact reviewed original/candidate pair".into());
    }
    for n in 0..2 {
        read_backup(store, r, &j, n, false)?;
        read_backup(store, r, &j, n, true)?;
    }
    Ok((id, j))
}
fn finish(
    store: &Store,
    r: &Receipt,
    receipt_id: &str,
    journal_id: &str,
    status: &str,
) -> Result<()> {
    if store
        .open_journal::<Outcome>(&r.token, "outcome")?
        .is_some()
    {
        return Err("Transaction already finalized".into());
    }
    let out = Outcome {
        schema: SCHEMA,
        journal_id: journal_id.into(),
        receipt_id: receipt_id.into(),
        status: status.into(),
    };
    store.seal_journal(&r.token, "outcome", &out)?;
    if store
        .open_journal::<Outcome>(&r.token, "outcome")?
        .map(|(_, o)| o)
        != Some(out)
    {
        return Err("Outcome readback failed".into());
    }
    Ok(())
}
pub fn apply_candidate(
    store: &Store,
    receipt_id: &str,
    input: &Candidate<'_>,
    qualified: &Qualification,
    confirmation: &str,
) -> Result<()> {
    if confirmation != format!("APPLY CANDIDATE {}", id_prefix(receipt_id)?) {
        return Err("Exact candidate apply confirmation required".into());
    }
    let (r, review, validation) = verify_receipt(store, receipt_id, true)?;
    if !qualified.matches(&review) || !qualified.matches_validation(&validation) {
        return Err("Runtime qualification mismatch".into());
    }
    let _project = review
        .intent
        .as_ref()
        .map(|b| store.operation_lease("projects", &b.project.id))
        .transpose()?;
    let _repo = crate::transaction::lock_worktree(store, &review.scope.repo)?;
    crate::transaction::ensure_worktree_clear(store, &review.scope.repo)?;
    if verify_review(
        store,
        &r.review_id,
        input.manifest,
        input.lock,
        input.proofs,
    )? != review
    {
        return Err("Candidate review changed".into());
    }
    if let Some(fingerprint) = validation.runtime_fingerprint.as_deref() {
        let binding = review
            .intent
            .as_ref()
            .ok_or("Missing bound runtime approval")?;
        super::intent::require_current_runtime(
            store,
            binding,
            fingerprint,
            &validation.runtime_version,
        )?;
    }
    let paths = target_paths(&review.target)?;
    let source = [
        review.source.manifest.as_str(),
        review.source.lock.as_deref().ok_or("Missing source lock")?,
    ];
    let candidate = [input.manifest, input.lock];
    let old = [
        read_regular(&review.scope.repo.join(paths[0]))?,
        read_regular(&review.scope.repo.join(paths[1]))?,
    ];
    for n in 0..2 {
        if scan::hash(&old[n]) != source[n] {
            return Err(
                "Exact original checkout bytes differ, including line endings; no write".into(),
            );
        }
    }
    let j = Journal {
        schema: SCHEMA,
        review_id: r.review_id.clone(),
        validation_id: r.validation_id.clone(),
        receipt_id: receipt_id.into(),
        target: review.target.clone(),
        scope: review.scope.clone(),
        nonce: r.nonce.clone(),
        files: std::array::from_fn(|n| FilePair {
            path: paths[n].into(),
            before: scan::hash(&old[n]),
            after: scan::hash(candidate[n]),
        }),
    };
    known_files(&j)?;
    // Receipt consumption is atomic and occurs before any checkout writes.
    store.consume_upgrade_receipt(receipt_id)?;
    store.journal_dir(&r.token, true)?;
    store.write_journal_file(&r.token, "lease", b"upgrade-v1\n")?;
    let _lease = lock_journal(store, &r.token)?;
    for n in 0..2 {
        store.write_journal_file(&r.token, &backup(n, false), &old[n])?;
        store.write_journal_file(&r.token, &backup(n, true), candidate[n])?;
    }
    store.seal_journal(&r.token, "journal", &j)?;
    let (journal_id, verified) = checked_journal(store, receipt_id, &r, &review)?;
    if verified != j {
        return Err("Journal readback mismatch".into());
    }
    for n in 0..2 {
        known_files(&j)?;
        if current(&j, n)? != FileState::Original {
            return Err("Target changed before apply".into());
        }
        let dest = j.scope.repo.join(&j.files[n].path);
        let temp = j.scope.repo.join(temporary(&j, n, false));
        stage(&temp, candidate[n], &dest)?;
        known_files(&j)?;
        if current(&j, n)? != FileState::Original {
            return Err("Target changed during staged apply".into());
        }
        replace(&temp, &dest)?;
        if scan::hash(&read_regular(&dest)?) != j.files[n].after {
            return Err("Applied byte readback failed".into());
        }
        #[cfg(test)]
        if n == 0 && qualified.interrupt_after_first {
            return Err("Synthetic interruption after first replacement".into());
        }
    }
    known_files(&j)?;
    for n in 0..2 {
        if scan::hash(&read_regular(&j.scope.repo.join(&j.files[n].path))?) != j.files[n].after {
            return Err("Application incomplete".into());
        }
    }
    finish(store, &r, receipt_id, &journal_id, "applied")
}
/// Runtime executable is not invoked during recovery. Qualification remains
/// unconstructable outside test fixtures until this path is publicly enabled.
pub fn recover_candidate(
    store: &Store,
    receipt_id: &str,
    qualified: &Qualification,
    confirmation: &str,
) -> Result<()> {
    if confirmation != format!("RECOVER CANDIDATE {}", id_prefix(receipt_id)?) {
        return Err("Exact recovery confirmation required".into());
    }
    let (r, review, _) = verify_receipt(store, receipt_id, false)?;
    if !qualified.matches(&review) {
        return Err("Review qualification mismatch".into());
    }
    let _project = review
        .intent
        .as_ref()
        .map(|b| store.operation_lease("projects", &b.project.id))
        .transpose()?;
    let _repo = crate::transaction::lock_worktree(store, &review.scope.repo)?;
    store.verify_upgrade_consumed(receipt_id)?;
    let _lease = lock_journal(store, &r.token)?;
    if store
        .open_journal::<Outcome>(&r.token, "outcome")?
        .is_some()
    {
        return Err("Transaction already finalized".into());
    }
    let (journal_id, j) = checked_journal(store, receipt_id, &r, &review)?;
    known_files(&j)?;
    for n in 0..2 {
        known_files(&j)?;
        if current(&j, n)? == FileState::Original {
            continue;
        }
        let old = read_backup(store, &r, &j, n, false)?;
        let dest = j.scope.repo.join(&j.files[n].path);
        let temp = j.scope.repo.join(temporary(&j, n, true));
        stage(&temp, &old, &dest)?;
        known_files(&j)?;
        if current(&j, n)? != FileState::Candidate {
            return Err("Target changed during recovery".into());
        }
        replace(&temp, &dest)?;
        if current(&j, n)? != FileState::Original {
            return Err("Recovery readback failed".into());
        }
    }
    known_files(&j)?;
    for n in 0..2 {
        if current(&j, n)? != FileState::Original {
            return Err("Recovery incomplete".into());
        }
        for recovery in [false, true] {
            let temp = j.scope.repo.join(temporary(&j, n, recovery));
            if temp.try_exists()? {
                let expected = if recovery {
                    &j.files[n].before
                } else {
                    &j.files[n].after
                };
                if scan::hash(&read_regular(&temp)?) != *expected {
                    return Err("Unknown temporary bytes preserved".into());
                }
                fs::remove_file(temp)?;
            }
        }
    }
    finish(store, &r, receipt_id, &journal_id, "rolled_back")
}

/// Recognize only signed bound alternate journals. A missing/incomplete
/// journal or invalid outcome blocks removing its registration, while other
/// projects retain their independent recovery lifecycle.
pub(crate) fn ensure_removable(
    store: &Store,
    project_id: &str,
    tokens: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    for id in store.artifact_ids(UPGRADE_RECEIPTS)? {
        let r: Receipt = store.get(UPGRADE_RECEIPTS, &id)?;
        if !tokens.contains(&r.token) {
            continue;
        }
        let review: Review = store.get(REVIEWS, &r.review_id)?;
        let Some(binding) = review.intent.as_ref() else {
            continue;
        };
        tokens.remove(&r.token);
        if binding.project.id != project_id {
            continue;
        }
        let (journal_id, _) = checked_journal(store, &id, &r, &review)?;
        let (_, out) = store
            .open_journal::<Outcome>(&r.token, "outcome")?
            .ok_or("Pending additional upgrade recovery; recover before removing project")?;
        if out.schema != SCHEMA
            || out.journal_id != journal_id
            || out.receipt_id != id
            || !matches!(out.status.as_str(), "applied" | "rolled_back")
        {
            return Err("Invalid alternate recovery outcome".into());
        }
    }
    Ok(())
}
/// Recovery requires only an authentic consumed receipt and signed real
/// validation/journal, not an installed runtime or still-current project config.
pub fn recover_bound_candidate(store: &Store, receipt_id: &str, confirmation: &str) -> Result<()> {
    let (_, review, validation) = verify_receipt(store, receipt_id, false)?;
    let qualified = Qualification::restore_real(store, &review, &validation)?;
    recover_candidate(store, receipt_id, &qualified, confirmation)
}
pub(crate) fn recover_for_project(
    store: &Store,
    project_id: &str,
    branch: &str,
    receipt_id: &str,
    confirmation: &str,
) -> Result<()> {
    let (_, review, _) = verify_receipt(store, receipt_id, false)?;
    if review.intent.as_ref().map(|b| b.project.id.as_str()) != Some(project_id)
        || review.scope.branch != branch
    {
        return Err("Recovery does not belong to selected project and branch".into());
    }
    // Recovery must survive changes to consent, runtime availability and expiry.
    recover_bound_candidate(store, receipt_id, confirmation)
}
pub(super) fn restore_qualification(
    store: &Store,
    review_id: &str,
    validation_id: &str,
    review: &Review,
) -> Result<Qualification> {
    Qualification::restore_real(
        store,
        review,
        &signed_validation(store, review_id, validation_id, review)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade_pnpm;
    use std::path::PathBuf;
    enum OwnedProofs {
        Pnpm(upgrade_pnpm::Catalog),
        Composer(crate::composer::FixtureCatalog),
        Yarn(crate::alternative_node::upgrade::PublicProofs),
        Bun(crate::alternative_node::upgrade::PublicProofs),
    }
    impl OwnedProofs {
        fn borrowed(&self) -> Proofs<'_> {
            match self {
                Self::Pnpm(p) => Proofs::Pnpm(p),
                Self::Composer(p) => Proofs::Composer(p),
                Self::Yarn(p) => Proofs::YarnClassic(p),
                Self::Bun(p) => Proofs::BunText(p),
            }
        }
    }
    struct Fixture {
        _temp: tempfile::TempDir,
        repo: PathBuf,
        store: Store,
        proofs: OwnedProofs,
        before_m: Vec<u8>,
        before_l: Vec<u8>,
        after_m: Vec<u8>,
        after_l: Vec<u8>,
        review_id: String,
        review: Review,
    }
    impl Fixture {
        fn new() -> Self {
            let (c, changes, m, l, nm, nl) = upgrade_pnpm::tests::fixture();
            Self::from_pair(OwnedProofs::Pnpm(c), changes, [m, l, nm, nl])
        }
        fn from_pair(
            proofs: OwnedProofs,
            changes: Vec<crate::approval::Change>,
            [m, l, nm, nl]: [Vec<u8>; 4],
        ) -> Self {
            let t = tempfile::tempdir().unwrap();
            let repo = t.path().join("repo");
            fs::create_dir(&repo).unwrap();
            let target = Target::for_adapter(proofs.borrowed().adapter());
            for args in [
                vec!["init", "-b", "main"],
                vec!["config", "user.name", "Fixture"],
                vec!["config", "user.email", "fixture@example.invalid"],
                vec!["config", "core.autocrlf", "false"],
            ] {
                repository::git(&repo, &args).unwrap();
            }
            fs::write(repo.join(&target.manifest_path), &m).unwrap();
            fs::write(repo.join(&target.lock_path), &l).unwrap();
            repository::git(&repo, &["add", &target.manifest_path, &target.lock_path]).unwrap();
            repository::git(&repo, &["commit", "-m", "synthetic fixture"]).unwrap();
            let store = Store::new(&t.path().join("state")).unwrap();
            let (review_id, review) = super::super::record_review(
                &store,
                &repo,
                "main",
                &nm,
                &nl,
                &changes,
                proofs.borrowed(),
            )
            .unwrap();
            Self {
                _temp: t,
                repo,
                store,
                proofs,
                before_m: m,
                before_l: l,
                after_m: nm,
                after_l: nl,
                review_id,
                review,
            }
        }
        fn input(&self) -> Candidate<'_> {
            Candidate {
                manifest: &self.after_m,
                lock: &self.after_l,
                proofs: self.proofs.borrowed(),
            }
        }

        fn approve(&self, q: &Qualification) -> String {
            let v = record_validation(&self.store, &self.review_id, &self.input(), q).unwrap();
            assert!(
                approve_candidate(&self.store, &self.review_id, &v, &self.input(), q, "no")
                    .is_err()
            );
            approve_candidate(
                &self.store,
                &self.review_id,
                &v,
                &self.input(),
                q,
                &format!("APPROVE CANDIDATE {}", &v[..12]),
            )
            .unwrap()
        }
        fn apply(&self, r: &str, q: &Qualification) -> Result<()> {
            apply_candidate(
                &self.store,
                r,
                &self.input(),
                q,
                &format!("APPLY CANDIDATE {}", &r[..12]),
            )
        }
        fn recover(&self, r: &str, q: &Qualification) -> Result<()> {
            recover_candidate(
                &self.store,
                r,
                q,
                &format!("RECOVER CANDIDATE {}", &r[..12]),
            )
        }
        fn assert_pair(&self, m: &[u8], l: &[u8]) {
            assert_eq!(
                fs::read(self.repo.join(&self.review.target.manifest_path)).unwrap(),
                m
            );
            assert_eq!(
                fs::read(self.repo.join(&self.review.target.lock_path)).unwrap(),
                l
            );
        }
    }
    #[test]
    fn exact_pnpm_command_contract_is_not_runtime_qualification() {
        let p = plan_pnpm_commands("pnpm@9.15.9", "9.15.9").unwrap();
        assert_eq!(
            p.resolve,
            [
                "install",
                "--lockfile-only",
                "--ignore-scripts",
                "--ignore-pnpmfile",
                "--registry=https://registry.npmjs.org/",
                "--reporter=append-only"
            ]
        );
        assert_eq!(p.install[1], "--frozen-lockfile");
        for (pin, observed) in [
            ("pnpm@9.15.9", "11.25.0"),
            ("pnpm@latest", "9.15.9"),
            ("pnpm@9", "9.15.9"),
            ("pnpm@^9.0.0", "9.15.9"),
            ("yarn@9.15.9", "9.15.9"),
        ] {
            assert!(plan_pnpm_commands(pin, observed).is_err());
        }
        assert!(super::super::require_qualified_adapter(&Target::pnpm()).is_err());
    }
    #[test]
    fn signed_check_approval_and_exact_apply_refuse_dirty_and_replay() {
        let f = Fixture::new();
        let failed = Qualification::fixture(&f.review, false, false);
        assert!(record_validation(&f.store, &f.review_id, &f.input(), &failed).is_err());
        let q = Qualification::fixture(&f.review, true, false);
        let r = f.approve(&q);
        repository::git(&f.repo, &["switch", "-c", "other"]).unwrap();
        assert!(f.apply(&r, &q).is_err());
        repository::git(&f.repo, &["switch", "main"]).unwrap();
        fs::write(f.repo.join("unrelated.txt"), b"x").unwrap();
        assert!(f.apply(&r, &q).is_err());
        fs::remove_file(f.repo.join("unrelated.txt")).unwrap();
        f.assert_pair(&f.before_m, &f.before_l);
        assert!(apply_candidate(&f.store, &r, &f.input(), &q, "no").is_err());
        f.apply(&r, &q).unwrap();
        f.assert_pair(&f.after_m, &f.after_l);
        assert!(f.recover(&r, &q).is_err());
        fs::write(f.repo.join("package.json"), &f.before_m).unwrap();
        fs::write(f.repo.join("pnpm-lock.yaml"), &f.before_l).unwrap();
        assert!(f.apply(&r, &q).is_err());
        assert_eq!(
            repository::scope(&f.repo, "main").unwrap().commit,
            f.review.scope.commit
        );
        f.assert_pair(&f.before_m, &f.before_l);
    }
    #[test]
    fn interrupted_pair_recovery_refuses_tamper_unrelated_and_replay() {
        let f = Fixture::new();
        let q = Qualification::fixture(&f.review, true, true);
        let r = f.approve(&q);
        assert!(
            f.apply(&r, &q)
                .unwrap_err()
                .to_string()
                .contains("Synthetic interruption")
        );
        f.assert_pair(&f.after_m, &f.before_l);
        assert!(crate::transaction::ensure_worktree_clear(&f.store, &f.repo).is_err());
        let alias = f.repo.join("..").join(f.repo.file_name().unwrap());
        assert_ne!(alias, f.review.scope.repo);
        assert_eq!(dunce::canonicalize(&alias).unwrap(), f.review.scope.repo);
        assert!(crate::transaction::ensure_worktree_clear(&f.store, &alias).is_err());
        let receipt: Receipt = f.store.get(UPGRADE_RECEIPTS, &r).unwrap();
        let backup = f
            .store
            .journal_dir(&receipt.token, false)
            .unwrap()
            .join("manifest.before");
        fs::write(&backup, b"tampered").unwrap();
        assert!(f.recover(&r, &q).is_err());
        f.assert_pair(&f.after_m, &f.before_l);
        fs::write(&backup, &f.before_m).unwrap();
        fs::write(f.repo.join("unrelated.txt"), b"preserve").unwrap();
        assert!(f.recover(&r, &q).is_err());
        assert_eq!(fs::read(f.repo.join("unrelated.txt")).unwrap(), b"preserve");
        fs::remove_file(f.repo.join("unrelated.txt")).unwrap();
        fs::write(f.repo.join("package.json"), b"unrelated").unwrap();
        assert!(f.recover(&r, &q).is_err());
        assert_eq!(fs::read(f.repo.join("package.json")).unwrap(), b"unrelated");
        fs::write(f.repo.join("package.json"), &f.after_m).unwrap();
        f.recover(&r, &q).unwrap();
        f.assert_pair(&f.before_m, &f.before_l);
        assert!(crate::transaction::ensure_worktree_clear(&f.store, &f.repo).is_ok());
        assert!(crate::transaction::ensure_worktree_clear(&f.store, &alias).is_ok());
        assert!(!repository::scope(&f.repo, "main").unwrap().dirty);
        assert!(f.apply(&r, &q).is_err());
        assert!(f.recover(&r, &q).is_err());
    }
    #[test]
    fn composer_yarn_bun_exact_pairs_recover_with_same_signed_transaction() {
        use crate::{alternative_node::upgrade as alt, composer_update};
        use alt::tests as t;
        let (m, l, nl, c, p) = composer_update::tests::fixture();
        let m = composer_update::tests::raw(&m);
        let l = composer_update::tests::raw(&l);
        let nl = composer_update::tests::raw(&nl);
        let nm = composer_update::prepare_manifest(&m, &l, &c, &p).unwrap();
        let composer = Fixture::from_pair(OwnedProofs::Composer(p), c, [m, l, nm, nl]);
        let m = t::manifest("yarn@1.22.22");
        let l = t::classic("1.0.0", "^1.0.0", "2.0.0", "registry.npmjs.org");
        let nl = t::classic("1.1.0", "1.1.0", "2.0.0", "registry.npmjs.org");
        let nm = alt::prepare_manifest(&m, &l, &t::changes(), alt::Manager::Yarn).unwrap();
        let yarn = Fixture::from_pair(OwnedProofs::Yarn(t::proofs()), t::changes(), [m, l, nm, nl]);
        let m = t::manifest("bun@1.5.0");
        let l = t::bun("1.0.0", "^1.0.0", "2.0.0");
        let nl = t::bun("1.1.0", "1.1.0", "2.0.0");
        let nm = alt::prepare_manifest(&m, &l, &t::changes(), alt::Manager::Bun).unwrap();
        let bun = Fixture::from_pair(OwnedProofs::Bun(t::proofs()), t::changes(), [m, l, nm, nl]);
        for f in [composer, yarn, bun] {
            // Different proof type must never authorize a reviewed file pair.
            let wrong = upgrade_pnpm::Catalog::new();
            assert!(
                verify_review(
                    &f.store,
                    &f.review_id,
                    &f.after_m,
                    &f.after_l,
                    Proofs::Pnpm(&wrong)
                )
                .is_err()
            );
            let q = Qualification::fixture(&f.review, true, true);
            let r = f.approve(&q);
            assert!(
                f.apply(&r, &q)
                    .unwrap_err()
                    .to_string()
                    .contains("Synthetic interruption")
            );
            f.assert_pair(&f.after_m, &f.before_l);
            f.recover(&r, &q).unwrap();
            f.assert_pair(&f.before_m, &f.before_l);
            assert!(!repository::scope(&f.repo, "main").unwrap().dirty);
            assert_eq!(
                repository::scope(&f.repo, "main").unwrap().commit,
                f.review.scope.commit
            );
            assert!(f.apply(&r, &q).is_err());
        }
    }
    #[test]
    fn captured_real_manager_output_applies_with_signed_fixture_validation() {
        use crate::alternative_node::upgrade::{PublicProof, PublicProofs};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/runtime-node-2026-12-24");
        let catalog: upgrade_pnpm::Catalog =
            serde_json::from_slice(&fs::read(root.join("proofs.json")).unwrap()).unwrap();
        let alternate: PublicProofs = catalog
            .values()
            .map(|v| {
                let n = v["name"].as_str().unwrap();
                let ver = v["version"].as_str().unwrap();
                (
                    (n.to_owned(), ver.to_owned()),
                    PublicProof::from_exact_metadata(n, ver, v).unwrap(),
                )
            })
            .collect();
        let receipts: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("lock-receipts.json")).unwrap()).unwrap();
        for (proofs, manager, lock) in [
            (OwnedProofs::Pnpm(catalog), "pnpm9", "pnpm-lock.yaml"),
            (
                OwnedProofs::Yarn(alternate.clone()),
                "yarn-classic",
                "yarn.lock",
            ),
            (OwnedProofs::Bun(alternate), "bun", "bun.lock"),
        ] {
            let receipt = receipts
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["manager"] == manager)
                .unwrap();
            let read = |phase: &str, file: &str| {
                fs::read(root.join(manager).join(format!("{phase}-{file}"))).unwrap()
            };
            let m = read("before", "manifest.json");
            let l = read("before", lock);
            let nm = read("after", "manifest.json");
            let nl = read("after", lock);
            for (phase, m, l) in [("before", &m, &l), ("after", &nm, &nl)] {
                assert_eq!(
                    scan::hash(m),
                    receipt[format!("{phase}_manifest_sha256")]
                        .as_str()
                        .unwrap()
                );
                assert_eq!(
                    scan::hash(l),
                    receipt[format!("{phase}_sha256")].as_str().unwrap()
                );
            }
            let steps = receipt["steps"].as_array().unwrap();
            let required = [
                "baseline-resolve",
                "candidate-resolve",
                "baseline-frozen",
                "baseline-trusted-validation",
                "candidate-frozen",
                "candidate-trusted-validation",
            ];
            let passed = steps.len() == 6
                && required
                    .iter()
                    .all(|k| steps.iter().any(|v| v["step"] == *k && v["exit_code"] == 0));
            assert!(passed);
            let changes = vec![crate::approval::Change {
                id: "dependencies:is-number".into(),
                category: "dependencies".into(),
                name: "is-number".into(),
                from: "6.0.0".into(),
                declared: "6.0.0".into(),
                target: "7.0.0".into(),
                update_type: "major".into(),
            }];
            let f = Fixture::from_pair(proofs, changes, [m, l, nm, nl]);
            let q = Qualification::fixture(&f.review, passed, false);
            let r = f.approve(&q);
            // Candidate resolver + frozen install/validation ran on public
            // synthetic Linux cloud; this Windows fixture exercises the exact
            // captured outputs in the independently signed transaction.
            f.apply(&r, &q).unwrap();
            f.assert_pair(&f.after_m, &f.after_l);
            assert_eq!(
                repository::scope(&f.repo, "main").unwrap().commit,
                f.review.scope.commit
            );
            assert!(f.apply(&r, &q).is_err());
        }
    }
    #[test]
    fn validation_cannot_be_reused_across_identical_dependency_pairs_in_distinct_repositories() {
        let a = Fixture::new();
        let b = Fixture::new();
        assert_eq!(a.review.source, b.review.source);
        assert_eq!(a.review.candidate, b.review.candidate);
        assert_ne!(a.review.scope.repo, b.review.scope.repo);
        let q = Qualification::fixture(&a.review, true, false);
        assert!(record_validation(&b.store, &b.review_id, &b.input(), &q).is_err());
    }
}

#[cfg(test)]
mod branch_retirement_receipt_tests {
    use super::unconsumed_receipt_phase;
    #[test]
    fn approved_or_expired_unconsumed_journal_and_backward_clock_are_invalid() {
        assert_eq!(
            unconsumed_receipt_phase(10, 20, 11, false).unwrap(),
            "approved"
        );
        assert_eq!(
            unconsumed_receipt_phase(10, 20, 20, false).unwrap(),
            "expired"
        );
        assert!(unconsumed_receipt_phase(10, 20, 11, true).is_err());
        assert!(unconsumed_receipt_phase(10, 20, 21, true).is_err());
        assert!(unconsumed_receipt_phase(10, 20, 9, false).is_err());
    }
}

#[cfg(test)]
pub(crate) fn assert_local_cross_mode_rejected(
    store: &Store,
    review_id: &str,
    validation_id: &str,
    review: &Review,
    expected: &LocalComposerProof,
) -> Result<()> {
    let local: Validation = store.get(UPGRADE_VALIDATIONS, validation_id)?;
    assert_eq!(local.local_composer_proof.as_ref(), Some(expected));
    assert!(local.archive_proof_digest.is_none());
    let mut both = local.clone();
    both.archive_proof_digest = Some("0".repeat(64));
    let id = store.put(UPGRADE_VALIDATIONS, &both)?;
    assert!(signed_validation(store, review_id, &id, review).is_err());
    let mut missing = local;
    missing.local_composer_proof = None;
    assert!(
        serde_json::to_value(&missing)?
            .get("localComposerProof")
            .is_none()
    );
    let id = store.put(UPGRADE_VALIDATIONS, &missing)?;
    assert!(restore_qualification(store, review_id, &id, review).is_err());
    Ok(())
}
