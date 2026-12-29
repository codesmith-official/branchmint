//! Test-only portal adapter. No browser action can provide a local proof.
use super::*;
use crate::upgrade::portal_flow as flow;

fn resolve(
    store: &Store,
    rid: &str,
    catalogue: &composer::FixtureCatalog,
    fingerprint: &str,
    profile_id: &str,
    source_bundle: Option<&ReviewedBundle>,
) -> Result<ResolvedCandidate> {
    if !approved() {
        return Err("Exact approved offline fixture only".into());
    }
    let p = bind_consumed(store, rid, catalogue, fingerprint, profile_id)?;
    let plan = &p.consumed.intent;
    exact_scope(plan)?;
    let (scope, m, l) = snapshot(&plan.scope.repo, &plan.scope.branch, &plan.target)?;
    let runtime = discover(plan)?;
    let binding: Binding = store.get(COMPOSER_LOCAL_FIXTURE, profile_id)?;
    if binding.provider_preview_id.as_deref() != source_bundle.map(|b| b.preview_id.as_str()) {
        return Err("Actual source bundle does not match signed prepared profile".into());
    }
    if let Some(bundle) = source_bundle {
        if bundle.catalogue != *catalogue || bundle.sources != binding.sources {
            return Err("Actual source bundle differs from signed profile".into());
        }
    }
    binding.verify(catalogue, &runtime, &scope, &m, &l)?;
    let job = tempfile::tempdir()?;
    let root = job.path();
    let env = runtime.env(root)?;
    configure_reviewed_home(root, &binding, (&m, &l), catalogue, true)?;
    if env.get(&OsString::from("COMPOSER_DISABLE_NETWORK")) != Some(&OsString::from("1")) {
        return Err("Offline fixture only".into());
    }
    let cwd = root.join("resolve");
    fs::create_dir(&cwd)?;
    let ([nm, nl], _) = native_resolution(
        &runtime,
        &cwd,
        &env,
        fingerprint,
        &binding,
        (&m, &l),
        catalogue,
    )?;
    let (review_id, review) =
        upgrade::record_bound_review(store, &p.consumed, &nm, &nl, Proofs::Composer(catalogue))?;
    let baseline = local_checked_suite(
        &runtime,
        &scope,
        &binding,
        &root.join("baseline"),
        (&m, &l),
        [&m, &l],
        fingerprint,
        catalogue,
        source_bundle,
    )?;
    let updated = local_checked_suite(
        &runtime,
        &scope,
        &binding,
        &root.join("candidate"),
        (&m, &l),
        [&nm, &nl],
        fingerprint,
        catalogue,
        source_bundle,
    )?;
    let candidate = Candidate {
        mode: MODE.into(),
        binding: profile_id.into(),
        before: digest(&m, &l),
        after: digest(&nm, &nl),
        checks: vec![
            "frozen_install".into(),
            "validate_lock".into(),
            "platform_requirements".into(),
        ],
    };
    let evidence = Evidence {
        mode: MODE.into(),
        prep_id: p.prep_id,
        candidate_id: store.put(COMPOSER_LOCAL_FIXTURE, &candidate)?,
        review_sha256: scan::hash(&serde_json::to_vec(&review)?),
        baseline,
        updated,
    };
    let local = LocalComposerProof {
        mode: MODE.into(),
        evidence_id: store.put(COMPOSER_LOCAL_FIXTURE, &evidence)?,
        evidence_sha256: scan::hash(&serde_json::to_vec(&evidence)?),
    };
    let q = tx::Qualification::verified_local_composer_fixture(
        store,
        &review,
        fingerprint.into(),
        local,
    )?;
    let mut result = ResolvedCandidate {
        id: String::new(),
        review_id,
        review,
        manifest: nm,
        lock: nl,
        validation_id: None,
        status: "validated".into(),
        note: None,
        proofs: OwnedProofs::Composer(catalogue.clone()),
        qualification: None,
        composer_archive_proof: None,
    };
    let vid = tx::record_validation(store, &result.review_id, &result.candidate(), &q)?;
    result.validation_id = Some(vid);
    result.qualification = Some(q);
    persist(store, &mut result)?;
    Ok(result)
}
pub(crate) fn exercise(
    store: &Store,
    state_path: &Path,
    repo: &Path,
    catalogue: &composer::FixtureCatalog,
    fingerprint: &str,
    profile_id: &str,
    old: [&[u8]; 2],
    source_bundle: Option<&ReviewedBundle>,
    interrupt: bool,
) -> Result<()> {
    // Reserve the branch using the real index; report-only production draft is
    // intentionally not used to activate any Composer execution.
    let scan_id = register(store, repo, catalogue)?;
    let selections = [Selection {
        id: "composer:.:require:psr/log".into(),
        target: Some("3.0.2".into()),
    }];
    let guard = flow::BranchLease::acquire(store, "psrfixture", "main")?;
    let (id, _) = guard.record_draft(store, &scan_id, Adapter::ComposerRoot, &selections)?;
    drop(guard);
    let req = || flow::PrepareRequest {
        project_id: "psrfixture".into(),
        branch: "main".into(),
        intent_id: id.clone(),
        confirmation: format!("PREPARE UPGRADES {}", &id[..12]),
        runtime_fingerprint: fingerprint.into(),
        runtime_confirmation: format!("TRUST RUNTIME {}", &fingerprint[..12]),
        trusted_checks_confirmation: Some(format!("RUN TRUSTED CHECKS {}", &id[..12])),
    };
    // Real production entry points remain closed even with fixture opt-in.
    assert!(!flow::Policy::Production.allowed(Adapter::ComposerRoot));
    assert!(flow::runtime_preview(store, "psrfixture", "main", &id).is_err());
    assert!(flow::prepare(store, req()).is_err());
    let never = |_: &Store, _: &str| -> Result<ResolvedCandidate> {
        panic!("invalid fixture request reached resolver")
    };
    let mut bad = req();
    bad.confirmation = "YES".into();
    assert!(flow::prepare_with(store, bad, flow::Policy::Fixture, never).is_err());
    let mut bad = req();
    bad.runtime_fingerprint = "0".repeat(64);
    assert!(flow::prepare_with(store, bad, flow::Policy::Fixture, never).is_err());
    let mut bad = req();
    bad.trusted_checks_confirmation = Some("YES".into());
    assert!(flow::prepare_with(store, bad, flow::Policy::Fixture, never).is_err());
    let mut bad = req();
    bad.branch = "wrong".into();
    assert!(flow::prepare_with(store, bad, flow::Policy::Fixture, never).is_err());
    assert_eq!(
        flow::intent_status(store, "psrfixture", "main", &id)?["status"],
        "not_started"
    );
    let guard = flow::BranchLease::acquire(store, "psrfixture", "main")?;
    guard.require_intent(store, &id)?;
    let view = flow::prepare_with(store, req(), flow::Policy::Fixture, |s, r| {
        resolve(s, r, catalogue, fingerprint, profile_id, source_bundle)
    })?;
    drop(guard);
    assert_eq!(view["status"], "validated");
    // Public capability flags intentionally remain false; test-only policy
    // can exercise inner orchestration, production never gains approval.
    assert_eq!(view["canApprove"], false);
    let cid = view["candidateId"].as_str().ok_or("Missing candidate")?;
    let validation = view["validationId"].as_str().ok_or("Missing validation")?;
    assert!(flow::prepare_with(store, req(), flow::Policy::Fixture, never).is_err());
    let reopened = Store::new(state_path)?;
    let c = open_prepared(&reopened, cid)?;
    assert_eq!(
        c.qualification
            .as_ref()
            .ok_or("Missing qualification")?
            .archive_proof_digest(),
        None
    );
    assert!(upgrade::prepared_view(&reopened, "wrong", "main", cid).is_err());
    assert!(
        flow::approve(
            &reopened,
            "psrfixture",
            "main",
            cid,
            &format!("APPROVE CANDIDATE {}", &validation[..12])
        )
        .is_err()
    );
    assert!(
        flow::approve_with(
            &reopened,
            "psrfixture",
            "main",
            cid,
            "YES",
            flow::Policy::Fixture
        )
        .is_err()
    );
    let confirm = format!("APPROVE CANDIDATE {}", &validation[..12]);
    let guard = flow::BranchLease::acquire(&reopened, "psrfixture", "main")?;
    guard.require_candidate(&reopened, cid)?;
    let receipt = flow::approve_with(
        &reopened,
        "psrfixture",
        "main",
        cid,
        &confirm,
        flow::Policy::Fixture,
    )?;
    drop(guard);
    let rid = receipt["receiptId"]
        .as_str()
        .ok_or("Missing apply receipt")?;
    assert_eq!(
        flow::candidate_status(&reopened, "psrfixture", "main", cid)?["status"],
        "approved"
    );
    assert!(
        flow::approve_with(
            &reopened,
            "psrfixture",
            "main",
            cid,
            &confirm,
            flow::Policy::Fixture
        )
        .is_err()
    );
    let apply = format!("APPLY CANDIDATE {}", &rid[..12]);
    assert!(flow::apply(&reopened, "psrfixture", "main", cid, rid, &apply).is_err());
    assert!(
        flow::apply_with(
            &reopened,
            "psrfixture",
            "main",
            cid,
            rid,
            "YES",
            flow::Policy::Fixture
        )
        .is_err()
    );
    assert_eq!(regular_bytes(&repo.join("composer.json"))?, old[0]);
    assert_eq!(regular_bytes(&repo.join("composer.lock"))?, old[1]);
    let guard = flow::BranchLease::acquire(&reopened, "psrfixture", "main")?;
    guard.require_candidate(&reopened, cid)?;
    if interrupt {
        assert!(source_bundle.is_some());
        let err = flow::interrupt_composer_portal_application_fixture(
            &reopened,
            "psrfixture",
            "main",
            cid,
            rid,
            &apply,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Synthetic interruption"));
        drop(guard);
        assert_eq!(regular_bytes(&repo.join("composer.json"))?, c.manifest);
        assert_eq!(regular_bytes(&repo.join("composer.lock"))?, old[1]);
        let restarted = Store::new(state_path)?;
        let pending = flow::operation_status(&restarted, "psrfixture", "main")?;
        assert_eq!(pending["status"], "recovery_required");
        assert_eq!(pending["recoveryAvailable"], true);
        assert_eq!(pending["canStart"], false);
        let phrase = format!("RECOVER CANDIDATE {}", &rid[..12]);
        assert!(tx::recover_for_project(&restarted, "psrfixture", "wrong", rid, &phrase).is_err());
        assert!(tx::recover_for_project(&restarted, "psrfixture", "main", rid, "YES").is_err());
        tx::recover_for_project(&restarted, "psrfixture", "main", rid, &phrase)?;
        assert_eq!(regular_bytes(&repo.join("composer.json"))?, old[0]);
        assert_eq!(regular_bytes(&repo.join("composer.lock"))?, old[1]);
        let terminal = flow::operation_status(&restarted, "psrfixture", "main")?;
        assert_eq!(terminal["status"], "terminal");
        assert_eq!(terminal["candidateStatus"], "rolled_back");
        assert!(tx::recover_for_project(&restarted, "psrfixture", "main", rid, &phrase).is_err());
        assert!(repository::git(repo, &["status", "--porcelain"])?.is_empty());
        eprintln!(
            "PASS signed provider native portal interrupted exact-pair apply, restart indexed recovery, original bytes and replay denial"
        );
        return Ok(());
    }
    let result = flow::apply_with(
        &reopened,
        "psrfixture",
        "main",
        cid,
        rid,
        &apply,
        flow::Policy::Fixture,
    )?;
    drop(guard);
    assert_eq!(result["status"], "applied_local");
    assert_eq!(regular_bytes(&repo.join("composer.json"))?, c.manifest);
    assert_eq!(regular_bytes(&repo.join("composer.lock"))?, c.lock);
    assert!(
        flow::apply_with(
            &reopened,
            "psrfixture",
            "main",
            cid,
            rid,
            &apply,
            flow::Policy::Fixture
        )
        .is_err()
    );
    assert_eq!(
        flow::operation_status(&reopened, "psrfixture", "main")?["status"],
        "terminal"
    );
    assert!(!repo.join("vendor").exists());
    eprintln!(
        "PASS exact offline signed local Composer portal prepare/reopen/approve/apply, production gate and wrong scope/phrase/runtime/replay negatives"
    );
    Ok(())
}
