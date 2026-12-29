//! Test-only high-level qualification: local trust, never strict archive proof.
use super::*;
use crate::{
    approval::{self, Selection},
    nuget, project,
    scan::{Lookup, ScanLookups},
    upgrade::{self, Proofs, Review, transaction as tx},
};
use tx::LocalComposerProof;
const MODE: &str = "local-native-fixture-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Preparation {
    mode: String,
    profile_id: String,
    intent: upgrade::intent::IntentBinding,
    runtime_sha256: String,
    catalogue_proof_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_observation_id: Option<String>,
}
pub(super) struct Prepared {
    consumed: upgrade::intent::ConsumedPreparation,
    prep_id: String,
}
pub(super) fn prepare(
    store: &Store,
    repo: &Path,
    catalogue: &composer::FixtureCatalog,
    fingerprint: &str,
    profile_id: &str,
) -> Result<Prepared> {
    if !approved() {
        return Err("Exact opt-in synthetic fixture only".into());
    }
    let p: Binding = store.get(COMPOSER_LOCAL_FIXTURE, profile_id)?;
    let scan_id = register(store, repo, catalogue)?;
    let (intent_id, _) = intent::record_intent(
        store,
        &scan_id,
        Adapter::ComposerRoot,
        &[Selection {
            id: "composer:.:require:psr/log".into(),
            target: Some("3.0.2".into()),
        }],
    )?;
    let identity = intent::runtime_preview(store, "psrfixture", &intent_id)?;
    if identity.fingerprint()? != fingerprint || p.runtime_sha256 != fingerprint {
        return Err("Local and reviewed intent runtime differ".into());
    }
    let rid = intent::approve_prepare_with_runtime(
        store,
        "psrfixture",
        &intent_id,
        &format!("PREPARE UPGRADES {}", &intent_id[..12]),
        Some(&format!("RUN TRUSTED CHECKS {}", &intent_id[..12])),
        fingerprint,
        &format!("TRUST RUNTIME {}", &fingerprint[..12]),
    )?;
    bind_consumed(store, &rid, catalogue, fingerprint, profile_id)
}

fn register(store: &Store, repo: &Path, catalogue: &composer::FixtureCatalog) -> Result<String> {
    let (binding, _) = project::save(
        store,
        project::Input {
            id: "psrfixture".into(),
            name: "PSR synthetic local trust".into(),
            repo: repo.into(),
            default_branch: "main".into(),
            branches: vec!["main".into()],
            public_npm: false,
            allowed_scopes: vec![],
            public_composer_packages: vec!["psr/log".into(), "psr/container".into()],
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            public_nested_npm: false,
            notifications: None,
        },
        false,
        "REGISTER PROJECT psrfixture",
    )?;
    let mut report = scan::scan_with_lookups(
        repo,
        "main",
        false,
        ScanLookups {
            root: Lookup::None,
            composer: composer::Lookup::Fixture(catalogue),
            nested: Lookup::None,
            yarn: Lookup::None,
            bun: Lookup::None,
            nuget: nuget::Lookup::None,
        },
    )?;
    report.project = Some(binding);
    let (scan_id, _) = approval::store_report(store, report)?;
    Ok(scan_id)
}

fn bind_consumed(
    store: &Store,
    rid: &str,
    catalogue: &composer::FixtureCatalog,
    fingerprint: &str,
    profile_id: &str,
) -> Result<Prepared> {
    let p: Binding = store.get(COMPOSER_LOCAL_FIXTURE, profile_id)?;
    if let Some(id) = p.provider_preview_id.as_deref() {
        local_source_provider::verify_reference(
            store,
            id,
            &p.profile,
            &p.catalogue_sha256,
            &p.sources,
            true,
        )?;
    }
    let consumed = intent::consume_prepare(store, rid)?;
    if !consumed.receipt.trusted_checks
        || p.runtime_sha256 != fingerprint
        || consumed
            .receipt
            .runtime_identity
            .as_ref()
            .ok_or("Missing runtime approval")?
            .fingerprint()?
            != fingerprint
    {
        return Err("Exact local runtime and trusted checks required before execution".into());
    }
    if p.profile.source != consumed.intent.scope
        || p.profile.source_digests != consumed.intent.source
        || p.profile.changes != consumed.intent.changes
    {
        return Err("Local source profile differs from consumed native intent".into());
    }
    let prep = Preparation {
        mode: MODE.into(),
        profile_id: profile_id.into(),
        intent: consumed.binding.clone(),
        runtime_sha256: fingerprint.into(),
        catalogue_proof_sha256: Proofs::Composer(catalogue).digest()?,
        runtime_observation_id: None,
    };
    let prep_id = store.put(COMPOSER_LOCAL_FIXTURE, &prep)?;
    if store.get::<Preparation>(COMPOSER_LOCAL_FIXTURE, &prep_id)? != prep {
        return Err("Local preparation readback mismatch".into());
    }
    Ok(Prepared { consumed, prep_id })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CheckEvidence {
    pair: scan::Digests,
    checks: Vec<String>,
    synthetic_script_sha256: String,
    observed_versions: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Evidence {
    mode: String,
    prep_id: String,
    candidate_id: String,
    review_sha256: String,
    baseline: CheckEvidence,
    updated: CheckEvidence,
}
/// Local cache-only frozen verification: hashes are of explicitly reviewed
/// cache bytes. No Git archive/commit authentication is claimed or consulted.
fn local_checked_suite(
    runtime: &Runtime,
    scope: &repository::Scope,
    binding: &Binding,
    job: &Path,
    original: (&[u8], &[u8]),
    pair_bytes: [&[u8]; 2],
    fingerprint: &str,
    catalogue: &composer::FixtureCatalog,
    source_bundle: Option<&ReviewedBundle>,
) -> Result<CheckEvidence> {
    fs::create_dir(job)?;
    let env = runtime.env(job)?;
    configure_reviewed_home(job, binding, original, catalogue, false)?;
    if env.get(&OsString::from("COMPOSER_DISABLE_NETWORK")) != Some(&OsString::from("1")) {
        return Err("Exact offline local cache required".into());
    }
    let [manifest, lock] = pair_bytes;
    let l = upgrade_pnpm::strict_json(lock)?;
    let rows: Vec<_> = l["packages"]
        .as_array()
        .ok_or("Missing packages")?
        .iter()
        .chain(l["packages-dev"].as_array().ok_or("Missing dev packages")?)
        .collect();
    let mut expected = BTreeMap::new();
    let mut total = 0usize;
    for row in &rows {
        let name = row["name"].as_str().ok_or("Missing locked package name")?;
        let version = row["version"].as_str().ok_or("Missing locked version")?;
        let source = binding
            .sources
            .iter()
            .find(|s| s.name == name && s.version == version)
            .ok_or("Unreviewed local frozen release")?;
        if row["source"]["url"] != source.source_url
            || row["dist"]["url"] != source.dist_url
            || row["source"]["reference"] != source.reference
            || row["dist"]["reference"] != source.reference
        {
            return Err("Locked source changed from reviewed profile".into());
        }
        let data = if let Some(bundle) = source_bundle {
            bundle.archive(name, version)?.to_vec()
        } else {
            let id = CASES
                .iter()
                .find(|(_, n, v, _, _, _)| *n == name && *v == version)
                .ok_or("No approved fixture cache file")?
                .0;
            regular_bytes(
                &provenance()
                    .join("archives")
                    .join(format!("{id}.official.zip")),
            )?
        };
        total = total.checked_add(data.len()).ok_or("Cache size overflow")?;
        if total > 24 * 1024 * 1024 || scan::hash(&data) != source.archive_sha256 {
            return Err("Reviewed local archive bytes changed or exceed fixture bound".into());
        }
        let github_path = source
            .source_url
            .strip_prefix("https://github.com/")
            .ok_or("Invalid reviewed source")?
            .strip_suffix(".git")
            .ok_or("Noncanonical reviewed source")?;
        let (org, repo) = github_path.split_once('/').ok_or("Invalid reviewed repo")?;
        let root = format!("{org}-{repo}-{}", &source.reference[..7]);
        let files = archive_proof::reviewed_local_composer_zip(&source.reference, &root, &data)?;
        let cache = job
            .join("cache/files")
            .join(name)
            .join(format!("{}.zip", source.cache_key));
        fs::create_dir_all(cache.parent().ok_or("Missing cache parent")?)?;
        fs::write(&cache, &data)?;
        let mut permissions = fs::metadata(&cache)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&cache, permissions)?;
        if expected
            .insert(name.to_owned(), (source, files, cache))
            .is_some()
        {
            return Err("Duplicate reviewed frozen package".into());
        }
    }
    let cwd = job.join("snapshot");
    fs::create_dir(&cwd)?;
    crate::snapshot::copy(scope, &cwd)?;
    fs::write(cwd.join("composer.json"), manifest)?;
    fs::write(cwd.join("composer.lock"), lock)?;
    let tracked = inventory(scope, &cwd)?;
    for args in [
        &[
            "validate",
            "--strict",
            "--check-lock",
            "--no-check-all",
            "--no-check-publish",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ][..],
        &[
            "install",
            "--prefer-dist",
            "--no-progress",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ][..],
        &[
            "check-platform-reqs",
            "--lock",
            "--no-plugins",
            "--no-scripts",
            "--no-interaction",
        ][..],
    ] {
        run(runtime, &cwd, &env, fingerprint, args)?;
    }
    let verify_installed = || -> Result<BTreeMap<String, String>> {
        if inventory(scope, &cwd)? != tracked {
            return Err("Trusted local frozen phase changed tracked files".into());
        }
        let installed = upgrade_pnpm::strict_json(&regular_bytes(
            &cwd.join("vendor/composer/installed.json"),
        )?)?;
        let installed = installed["packages"]
            .as_array()
            .ok_or("Missing installed packages")?;
        if installed.len() != expected.len() {
            return Err("Unexpected installed package count".into());
        }
        let mut versions = BTreeMap::new();
        for row in &rows {
            let name = row["name"].as_str().ok_or("Missing package name")?;
            let (source, files, cache) = &expected[name];
            let actual = installed
                .iter()
                .find(|p| p["name"] == name && p["version"] == source.version)
                .ok_or("Wrong local installed package")?;
            if actual["installation-source"] != "dist"
                || actual["source"] != row["source"]
                || actual["dist"] != row["dist"]
                || actual["autoload"] != row["autoload"]
                || walk_files(&cwd.join("vendor").join(name))? != *files
                || scan::hash(&regular_bytes(cache)?) != source.archive_sha256
            {
                return Err("Installed content, metadata or reviewed local cache changed".into());
            }
            versions.insert(name.into(), source.version.clone());
        }
        Ok(versions)
    };
    let observed_versions = verify_installed()?;
    // The separate application check has explicit signed consent and pinned fixture bytes.
    let script = provenance().join("synthetic-check.php");
    let synthetic_script_sha256 = fingerprint_file(&script)?;
    if synthetic_script_sha256 != "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
    {
        return Err("Trusted synthetic app check changed".into());
    }
    let version = observed_versions
        .get("psr/log")
        .ok_or("Missing selected fixture version")?;
    let output = Command::new(&runtime.exe)
        .arg("-n")
        .arg(&script)
        .arg(&cwd)
        .arg(version)
        .current_dir(&cwd)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success()
        || !String::from_utf8(output.stdout)?.starts_with("PASS PHP 8.4.29 psr/log ")
        || verify_installed()? != observed_versions
        || runtime.fingerprint()? != fingerprint
    {
        return Err("Trusted separate application check failed or changed reviewed state".into());
    }
    Ok(CheckEvidence {
        pair: pair(manifest, lock),
        checks: vec!["frozen_install".into(), "test".into()],
        synthetic_script_sha256,
        observed_versions,
    })
}

fn checked_suite(s: SuiteEvidence) -> CheckEvidence {
    CheckEvidence {
        pair: s.pair,
        checks: s.checks,
        synthetic_script_sha256: "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
            .into(),
        observed_versions: s
            .installed
            .into_iter()
            .map(|(n, p)| (n, p.version))
            .collect(),
    }
}
pub(crate) fn verify_evidence(
    store: &Store,
    review: &Review,
    fingerprint: &str,
    proof: &LocalComposerProof,
) -> Result<()> {
    // Compiled only for this approved fixture; recovery need not execute or
    // rediscover the runtime. Production validation has no such field.
    if std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_COMPOSER_TEST").as_deref() != Ok("1")
        || proof.mode != MODE
        || review.target.adapter != Adapter::ComposerRoot
    {
        return Err("Local Composer fixture proof is not enabled".into());
    }
    let evidence: Evidence = store.get(COMPOSER_LOCAL_FIXTURE, &proof.evidence_id)?;
    let prep: Preparation = store.get(COMPOSER_LOCAL_FIXTURE, &evidence.prep_id)?;
    let binding: Binding = store.get(COMPOSER_LOCAL_FIXTURE, &prep.profile_id)?;
    match (
        &prep.runtime_observation_id,
        &binding.bound_source_intent,
        binding.provider_preview_id.as_deref(),
    ) {
        (None, None, Some(id)) if binding.bound_source_transport.is_none() => {
            local_source_provider::verify_reference(
                store,
                id,
                &binding.profile,
                &binding.catalogue_sha256,
                &binding.sources,
                false,
            )?
        }
        (None, None, None) if binding.bound_source_transport.is_none() => {}
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        (Some(observation), Some(intent_id), Some(id)) if intent_id == &prep.intent.intent_id => {
            local_source_provider::verify_bound_reference(
                store,
                id,
                &binding.profile,
                &binding.catalogue_sha256,
                &binding.sources,
                &prep.intent,
                fingerprint,
                &binding.review_phrase,
            )?;
            if let Some(transport) = binding.bound_source_transport.as_deref() {
                local_source_provider::verify_transport_reference(store, id, transport)?;
            }
            crate::upgrade::runner::composer_runtime_linux::verify_observation_reference(
                store,
                observation,
                &prep.intent,
                fingerprint,
            )?;
        }
        _ => {
            return Err(
                "Bound source and runtime proof must match exact intent; no mixed proof mode"
                    .into(),
            );
        }
    }
    let candidate: Candidate = store.get(COMPOSER_LOCAL_FIXTURE, &evidence.candidate_id)?;
    if evidence.mode != MODE
        || prep.mode != MODE
        || binding.mode != MODE
        || candidate.mode != MODE
        || proof.evidence_sha256 != scan::hash(&serde_json::to_vec(&evidence)?)
        || evidence.review_sha256 != scan::hash(&serde_json::to_vec(review)?)
        || review.intent.as_ref() != Some(&prep.intent)
        || candidate.binding != prep.profile_id
        || prep.catalogue_proof_sha256 != review.proof_digest
        || binding.profile.source != review.scope
        || binding.profile.source_digests != review.source
        || binding.profile.changes != review.changes
        || candidate.before != review.source
        || candidate.after != review.candidate
        || prep.runtime_sha256 != fingerprint
        || binding.runtime_sha256 != fingerprint
        || binding.profile.registry != "https://repo.packagist.org/"
        || evidence.baseline.pair != review.source
        || evidence.updated.pair != review.candidate
        || candidate.checks != ["frozen_install", "validate_lock", "platform_requirements"]
    {
        return Err("Local fixture proof differs from signed exact review".into());
    }
    for (s, ver) in [(&evidence.baseline, "3.0.0"), (&evidence.updated, "3.0.2")] {
        if s.checks != ["frozen_install", "test"]
            || s.synthetic_script_sha256
                != "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
            || s.observed_versions
                != BTreeMap::from([
                    ("psr/log".into(), ver.into()),
                    ("psr/container".into(), "2.0.2".into()),
                ])
        {
            return Err("Missing exact actual local frozen/app test evidence".into());
        }
    }
    Ok(())
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn record_bound_native_candidate(
    store: &Store,
    consumed: &intent::ConsumedPreparation,
    profile: LocalProfile,
    bundle: ReviewedBundle,
    source_phrase: &str,
    observation_id: &str,
    fingerprint: &str,
    manifest: Vec<u8>,
    lock: Vec<u8>,
    baseline_versions: BTreeMap<String, String>,
    candidate_versions: BTreeMap<String, String>,
) -> Result<ResolvedCandidate> {
    let expected_transport = if local_source_provider::ci_guard().is_ok() {
        "direct-public-https-v1"
    } else {
        "captured-public-fixture-v1"
    };
    if bundle.transport.as_deref() != Some(expected_transport) {
        return Err(
            "Actual bound source acquisition transport differs from exact qualification mode"
                .into(),
        );
    }
    let binding = Binding {
        mode: MODE.into(),
        profile,
        catalogue_sha256: scan::hash(&serde_json::to_vec(&bundle.catalogue)?),
        sources: bundle.sources,
        provider_preview_id: Some(bundle.preview_id),
        bound_source_intent: Some(consumed.binding.intent_id.clone()),
        bound_source_transport: bundle.transport,
        runtime_sha256: fingerprint.into(),
        fixture_transport:
            "typed reviewed runtime and persisted exact public source; local trust only".into(),
        review_phrase: source_phrase.into(),
    };
    local_source_provider::verify_bound_reference(
        store,
        binding
            .provider_preview_id
            .as_deref()
            .ok_or("Missing bound source")?,
        &binding.profile,
        &binding.catalogue_sha256,
        &binding.sources,
        &consumed.binding,
        fingerprint,
        source_phrase,
    )?;
    crate::upgrade::runner::composer_runtime_linux::verify_observation_reference(
        store,
        observation_id,
        &consumed.binding,
        fingerprint,
    )?;
    let profile_id = store.put(COMPOSER_LOCAL_FIXTURE, &binding)?;
    let preparation = Preparation {
        mode: MODE.into(),
        profile_id: profile_id.clone(),
        intent: consumed.binding.clone(),
        runtime_sha256: fingerprint.into(),
        catalogue_proof_sha256: Proofs::Composer(&bundle.catalogue).digest()?,
        runtime_observation_id: Some(observation_id.into()),
    };
    let prep_id = store.put(COMPOSER_LOCAL_FIXTURE, &preparation)?;
    let (review_id, review) = upgrade::record_bound_review(
        store,
        consumed,
        &manifest,
        &lock,
        Proofs::Composer(&bundle.catalogue),
    )?;
    let candidate = Candidate {
        mode: MODE.into(),
        binding: profile_id,
        before: review.source.clone(),
        after: review.candidate.clone(),
        checks: vec![
            "frozen_install".into(),
            "validate_lock".into(),
            "platform_requirements".into(),
        ],
    };
    let checks = |pair, observed_versions| CheckEvidence {
        pair,
        checks: vec!["frozen_install".into(), "test".into()],
        synthetic_script_sha256: "226873a9bf9ffa60826f349cecf94056e4c13592eed249ffe58d091cdd1c4eec"
            .into(),
        observed_versions,
    };
    let evidence = Evidence {
        mode: MODE.into(),
        prep_id,
        candidate_id: store.put(COMPOSER_LOCAL_FIXTURE, &candidate)?,
        review_sha256: scan::hash(&serde_json::to_vec(&review)?),
        baseline: checks(review.source.clone(), baseline_versions),
        updated: checks(review.candidate.clone(), candidate_versions),
    };
    let proof = LocalComposerProof {
        mode: MODE.into(),
        evidence_id: store.put(COMPOSER_LOCAL_FIXTURE, &evidence)?,
        evidence_sha256: scan::hash(&serde_json::to_vec(&evidence)?),
    };
    let qualification = tx::Qualification::verified_local_composer_fixture(
        store,
        &review,
        fingerprint.into(),
        proof,
    )?;
    let mut result = ResolvedCandidate {
        id: String::new(),
        review_id,
        review,
        manifest,
        lock,
        validation_id: None,
        status: "validated".into(),
        note: None,
        proofs: OwnedProofs::Composer(bundle.catalogue),
        qualification: None,
        composer_archive_proof: None,
    };
    result.validation_id = Some(tx::record_validation(
        store,
        &result.review_id,
        &result.candidate(),
        &qualification,
    )?);
    result.qualification = Some(qualification);
    persist(store, &mut result)?;
    Ok(result)
}
pub(super) fn exercise(
    store: &Store,
    state_path: &Path,
    job: &Path,
    prepared: Prepared,
    runtime: &Runtime,
    catalogue: &composer::FixtureCatalog,
    fingerprint: &str,
    cid: &str,
    old: [&[u8]; 2],
    new: [&[u8]; 2],
) -> Result<()> {
    fs::create_dir(job)?;
    let (review_id, review) = upgrade::record_bound_review(
        store,
        &prepared.consumed,
        new[0],
        new[1],
        Proofs::Composer(catalogue),
    )?;
    // Existing verified offline fixture helper runs frozen install, native
    // validation and the separately checksum-pinned real synthetic app test.
    // Archive evidence secures test inputs, not a production archive qualification.
    let baseline = checked_suite(validate(
        runtime,
        &prepared.consumed.intent,
        &review.scope,
        &job.join("baseline"),
        old,
        fingerprint,
        catalogue,
    )?);
    let updated = checked_suite(validate(
        runtime,
        &prepared.consumed.intent,
        &review.scope,
        &job.join("updated"),
        new,
        fingerprint,
        catalogue,
    )?);
    let evidence = Evidence {
        mode: MODE.into(),
        prep_id: prepared.prep_id,
        candidate_id: cid.into(),
        review_sha256: scan::hash(&serde_json::to_vec(&review)?),
        baseline,
        updated,
    };
    let local = LocalComposerProof {
        mode: MODE.into(),
        evidence_id: store.put(COMPOSER_LOCAL_FIXTURE, &evidence)?,
        evidence_sha256: scan::hash(&serde_json::to_vec(&evidence)?),
    };
    let qualified = tx::Qualification::verified_local_composer_fixture(
        store,
        &review,
        fingerprint.into(),
        local.clone(),
    )?;
    assert_eq!(qualified.archive_proof_digest(), None);
    let input = tx::Candidate {
        manifest: new[0],
        lock: new[1],
        proofs: Proofs::Composer(catalogue),
    };
    let validation = tx::record_validation(store, &review_id, &input, &qualified)?;
    drop(prepared.consumed); // release project intent lock before approval/apply.
    let reopened = Store::new(state_path)?;
    let qualified = tx::restore_qualification(&reopened, &review_id, &validation, &review)?;
    assert_eq!(qualified.archive_proof_digest(), None);
    let approve = format!("APPROVE CANDIDATE {}", &validation[..12]);
    assert!(
        tx::approve_candidate(
            &reopened,
            &review_id,
            &validation,
            &input,
            &qualified,
            "YES"
        )
        .is_err()
    );
    let mut tampered = local.clone();
    tampered.evidence_sha256 = "0".repeat(64);
    assert!(
        tx::Qualification::verified_local_composer_fixture(
            &reopened,
            &review,
            fingerprint.into(),
            tampered
        )
        .is_err()
    );
    tx::assert_local_cross_mode_rejected(&reopened, &review_id, &validation, &review, &local)?;
    let rid = tx::approve_candidate(
        &reopened,
        &review_id,
        &validation,
        &input,
        &qualified,
        &approve,
    )?;
    let apply = format!("APPLY CANDIDATE {}", &rid[..12]);
    let recover = format!("RECOVER CANDIDATE {}", &rid[..12]);
    assert!(tx::apply_candidate(&reopened, &rid, &input, &qualified, "YES").is_err());
    assert!(
        tx::apply_candidate(
            &reopened,
            &rid,
            &input,
            &qualified.interrupt_for_fixture(),
            &apply
        )
        .unwrap_err()
        .to_string()
        .contains("Synthetic interruption")
    );
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.json"))?,
        new[0]
    );
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.lock"))?,
        old[1]
    );
    let reopened = Store::new(state_path)?;
    // Recover with only signed high-level receipt/validation/journal, no runtime invocation.
    assert!(tx::recover_for_project(&reopened, "wrong", "main", &rid, &recover).is_err());
    tx::recover_for_project(&reopened, "psrfixture", "main", &rid, &recover)?;
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.json"))?,
        old[0]
    );
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.lock"))?,
        old[1]
    );
    assert!(tx::recover_for_project(&reopened, "psrfixture", "main", &rid, &recover).is_err());
    let q = tx::restore_qualification(&reopened, &review_id, &validation, &review)?;
    assert!(tx::apply_candidate(&reopened, &rid, &input, &q, &apply).is_err());
    let rid2 = tx::approve_candidate(&reopened, &review_id, &validation, &input, &q, &approve)?;
    tx::apply_candidate(
        &reopened,
        &rid2,
        &input,
        &q,
        &format!("APPLY CANDIDATE {}", &rid2[..12]),
    )?;
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.json"))?,
        new[0]
    );
    assert_eq!(
        regular_bytes(&review.scope.repo.join("composer.lock"))?,
        new[1]
    );
    assert!(
        tx::apply_candidate(
            &reopened,
            &rid2,
            &input,
            &q,
            &format!("APPLY CANDIDATE {}", &rid2[..12])
        )
        .is_err()
    );
    eprintln!(
        "PASS high-level signed local mode: bound consumed intent, actual frozen/app checks, reopen, cross-mode/tamper, interruption, recover_for_project, exact apply/replay"
    );
    Ok(())
}

pub(super) mod portal_local;
