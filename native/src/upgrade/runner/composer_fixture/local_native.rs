//! Test-only offline proof of a distinct local-trust binding, not production approval.
use super::*;
use crate::composer_update::local_source_provider::{self, ReviewedBundle};
use crate::scan;
use crate::{
    approval::Change,
    composer_update::local_profile::{
        self, LocalProfile, LocalSource, ReviewedFile, RuntimeProfile,
    },
    state::COMPOSER_LOCAL_FIXTURE,
};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    mode: String,
    profile: LocalProfile,
    catalogue_sha256: String,
    sources: Vec<LocalSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_preview_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_source_intent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_source_transport: Option<String>,
    runtime_sha256: String,
    fixture_transport: String,
    review_phrase: String,
}
impl Binding {
    fn approve(
        profile: LocalProfile,
        catalogue: &composer::FixtureCatalog,
        runtime_sha256: String,
        sources: Vec<LocalSource>,
        provider_preview_id: Option<String>,
        phrase: &str,
    ) -> Result<Self> {
        let digest = crate::scan::hash(&serde_json::to_vec(&(
            &profile,
            &runtime_sha256,
            catalogue,
            &sources,
            &provider_preview_id,
        ))?);
        if phrase != format!("TRUST LOCAL COMPOSER {}", &digest[..12]) {
            return Err("Exact local Composer review phrase required".into());
        }
        Ok(Self {
            mode: "local-native-fixture-v1".into(),
            profile,
            catalogue_sha256: crate::scan::hash(&serde_json::to_vec(catalogue)?),
            runtime_sha256,
            sources,
            provider_preview_id,
            bound_source_intent: None,
            bound_source_transport: None,
            fixture_transport: "offline pinned PSR fixture only; not live registry provenance"
                .into(),
            review_phrase: phrase.into(),
        })
    }
    fn verify(
        &self,
        catalogue: &composer::FixtureCatalog,
        runtime: &Runtime,
        source: &repository::Scope,
        m: &[u8],
        l: &[u8],
    ) -> Result<Vec<u8>> {
        if self.mode != "local-native-fixture-v1"
            || self.profile.source != *source
            || self.runtime_sha256 != runtime.fingerprint()?
            || *self
                != Self::approve(
                    self.profile.clone(),
                    catalogue,
                    self.runtime_sha256.clone(),
                    self.sources.clone(),
                    self.provider_preview_id.clone(),
                    &self.review_phrase,
                )?
            || self.profile.runtime.php.path != runtime.exe
            || self.profile.runtime.phar.path
                != *runtime.entry.as_ref().ok_or("Fixture entry missing")?
            || fingerprint_file(&runtime.exe)? != self.profile.runtime.php.sha256
            || fingerprint_file(&self.profile.runtime.phar.path)?
                != self.profile.runtime.phar.sha256
        {
            return Err("Local fixture profile binding changed".into());
        }
        if self.profile.runtime.runtime_inventory_sha256
            != bundle()?.1.ok_or("Missing approved runtime inventory")?
        {
            return Err("Local runtime inventory changed".into());
        }
        local_profile::review_sources(&self.profile, catalogue, &self.sources, (m, l))?;
        local_profile::review(&self.profile, m, l, catalogue)
    }
}

fn reviewed_fixture_sources(catalogue: &composer::FixtureCatalog) -> Result<Vec<LocalSource>> {
    CASES
        .into_iter()
        .map(|(_, name, version, reference, archive_sha256, cache_key)| {
            let release = composer::upgrade_public_release(name, version, &catalogue[name])
                .ok_or("Missing reviewed source")?;
            Ok(LocalSource {
                name: name.into(),
                version: version.into(),
                source_url: release["source"]["url"]
                    .as_str()
                    .ok_or("Missing source URL")?
                    .into(),
                dist_url: release["dist"]["url"]
                    .as_str()
                    .ok_or("Missing dist URL")?
                    .into(),
                reference: reference.into(),
                archive_sha256: archive_sha256.into(),
                cache_key: cache_key.into(),
            })
        })
        .collect()
}

/// Native Composer's isolated catalog contains exact reviewed releases only.
/// No repository/global config/auth is copied; no network or fallback source.
fn configure_reviewed_home(
    job: &Path,
    binding: &Binding,
    old: (&[u8], &[u8]),
    catalogue: &composer::FixtureCatalog,
    resolving: bool,
) -> Result<()> {
    let releases =
        local_profile::review_sources(&binding.profile, catalogue, &binding.sources, old)?;
    let mut config = json!({"config":{"secure-http":true,"cache-read-only":true,"allow-plugins":false,"notify-on-install":false,"preferred-install":"dist"},"repositories":{"packagist.org":false}});
    if resolving {
        config["repositories"]["reviewed-local-catalog"] =
            json!({"type":"package","package":releases});
    }
    // Composer's generated lock may preserve the notification URL from source
    // metadata. The frozen phase performs no network and config disables it.
    fs::write(job.join("home/config.json"), serde_json::to_vec(&config)?)?;
    fs::write(job.join("home/composer.json"), b"{}")?;
    Ok(())
}

fn native_resolution(
    runtime: &Runtime,
    cwd: &Path,
    env: &BTreeMap<OsString, OsString>,
    fingerprint: &str,
    binding: &Binding,
    old: (&[u8], &[u8]),
    catalogue: &composer::FixtureCatalog,
) -> Result<([Vec<u8>; 2], Vec<crate::resolution::LockDelta>)> {
    let expected = local_profile::review(&binding.profile, old.0, old.1, catalogue)?;
    fs::write(cwd.join("composer.json"), old.0)?;
    fs::write(cwd.join("composer.lock"), old.1)?;
    runtime.verify_version(cwd, env)?;
    let args = local_profile::require_args(&binding.profile)?;
    run(
        runtime,
        cwd,
        env,
        fingerprint,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if upgrade_pnpm::strict_json(&regular_bytes(&cwd.join("composer.json"))?)?
        != upgrade_pnpm::strict_json(&expected)?
        || regular_bytes(&cwd.join("composer.lock"))? != old.1
    {
        return Err("Native Composer require changed an unapproved declaration or lock".into());
    }
    let args = local_profile::update_args(&binding.profile)?;
    run(
        runtime,
        cwd,
        env,
        fingerprint,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let nm = regular_bytes(&cwd.join("composer.json"))?;
    let nl = regular_bytes(&cwd.join("composer.lock"))?;
    let delta = local_profile::review_candidate_sources(
        &binding.profile,
        old,
        (&nm, &nl),
        catalogue,
        &binding.sources,
    )?;
    Ok(([nm, nl], delta))
}

fn frozen(
    runtime: &Runtime,
    catalogue: &composer::FixtureCatalog,
    job: &Path,
    pair_bytes: [&[u8]; 2],
    expected_version: &str,
    fingerprint: &str,
) -> Result<()> {
    fs::create_dir(job)?;
    let env = runtime.env(job)?;
    configure_home(job, catalogue, false)?;
    // Independently checked fixture assets protect this test from untrusted
    // downloads. This is NOT a claim of strict archive provenance in binding.
    let _fixture_cache = verified_archives(catalogue, &job.join("cache"))?;
    let cwd = job.join("snapshot");
    fs::create_dir(&cwd)?;
    fs::write(cwd.join("composer.json"), pair_bytes[0])?;
    fs::write(cwd.join("composer.lock"), pair_bytes[1])?;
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
            "--no-autoloader",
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
    if regular_bytes(&cwd.join("composer.json"))? != pair_bytes[0]
        || regular_bytes(&cwd.join("composer.lock"))? != pair_bytes[1]
    {
        return Err("Frozen local fixture changed pair".into());
    }
    let installed: Value =
        serde_json::from_slice(&regular_bytes(&cwd.join("vendor/composer/installed.json"))?)?;
    for (name, version) in [("psr/log", expected_version), ("psr/container", "2.0.2")] {
        if !installed["packages"]
            .as_array()
            .ok_or("Missing installed packages")?
            .iter()
            .any(|p| {
                p["name"] == name && p["version"] == version && p["installation-source"] == "dist"
            })
        {
            return Err("Local fixture installed unexpected package".into());
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Candidate {
    mode: String,
    binding: String,
    before: crate::scan::Digests,
    after: crate::scan::Digests,
    checks: Vec<String>,
}
fn digest(m: &[u8], l: &[u8]) -> crate::scan::Digests {
    crate::scan::Digests {
        manifest: scan::hash(m),
        lock: Some(scan::hash(l)),
    }
}

#[test]
#[ignore = "owner-approved exact offline PSR fixture; distinct local native test binding, no production gate"]
fn local_native_signed_review_resolve_frozen_and_durable_recovery() {
    run_fixture(false, false, SourceMode::Historical);
}

#[test]
#[ignore = "owner-approved exact offline PSR fixture: real high-level signed local transaction"]
fn local_native_signed_high_level_transaction() {
    run_fixture(true, false, SourceMode::Historical);
}

#[test]
#[ignore = "owner-approved exact offline PSR fixture: actual local portal orchestration"]
fn local_native_signed_portal_transaction() {
    run_fixture(false, true, SourceMode::Historical);
}

#[derive(Clone, Copy)]
enum SourceMode {
    Historical,
    Captured,
    CapturedRecovery,
    DirectCi,
}
#[test]
#[ignore = "actual offline synthetic native portal with signed captured-source provider bytes"]
fn local_native_signed_portal_transaction_from_captured_provider() {
    run_fixture(false, true, SourceMode::Captured);
}
#[test]
#[ignore = "actual offline signed provider native portal interrupted apply/restart recovery"]
fn local_native_signed_portal_transaction_provider_recovery() {
    run_fixture(false, true, SourceMode::CapturedRecovery);
}
#[test]
#[ignore = "single authorized exact public Linux CI; live source provider plus native portal requires already reviewed runtime fixture"]
fn local_native_signed_portal_transaction_from_direct_provider_ci() {
    run_fixture(false, true, SourceMode::DirectCi);
}

fn run_fixture(high_level: bool, portal: bool, source_mode: SourceMode) {
    assert!(approved());
    let fixture = root().join("fixture/public-packagist-psr");
    let mut catalogue = composer::FixtureCatalog::new();
    for name in ["log", "container"] {
        catalogue.insert(
            format!("psr/{name}"),
            serde_json::from_slice(
                &fs::read(
                    fixture
                        .join("metadata")
                        .join(format!("psr-{name}.full.json")),
                )
                .unwrap(),
            )
            .unwrap(),
        );
    }
    let t = tempfile::tempdir().unwrap();
    let repo = t.path().join("repo");
    fs::create_dir(&repo).unwrap();
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Synthetic"],
        vec!["config", "user.email", "fixture@example.invalid"],
        vec!["config", "core.autocrlf", "false"],
    ] {
        repository::git(&repo, &args).unwrap();
    }
    let m = fs::read(fixture.join("baseline-composer.json")).unwrap();
    let l = fs::read(fixture.join("baseline-composer.lock")).unwrap();
    assert_eq!(
        scan::hash(&m),
        "8674fa1d95fcdfafcd16d55cf0292a44327f922fd60fd80e223ddc6033df84d5"
    );
    assert_eq!(
        scan::hash(&l),
        "7c59b7566031a9fd680806f2475b7205130b156d2886b69b874ecf1eb8726341"
    );
    fs::write(repo.join("composer.json"), &m).unwrap();
    fs::write(repo.join("composer.lock"), &l).unwrap();
    repository::git(&repo, &["add", "composer.json", "composer.lock"]).unwrap();
    repository::git(&repo, &["commit", "-m", "local native synthetic fixture"]).unwrap();
    let scope = repository::scope(&repo, "main").unwrap();
    let runtime = Runtime {
        exe: php(),
        entry: Some(phar()),
        adapter: Adapter::ComposerRoot,
        version: "2.11.4".into(),
    };
    assert_eq!(fingerprint_file(&runtime.exe).unwrap(), PHP_SHA);
    assert_eq!(fingerprint_file(&phar()).unwrap(), PHAR_SHA);
    let fingerprint = runtime.fingerprint().unwrap();
    let profile = LocalProfile {
        source: scope.clone(),
        source_digests: digest(&m, &l),
        runtime: RuntimeProfile {
            php: ReviewedFile {
                path: php(),
                sha256: PHP_SHA.into(),
            },
            phar: ReviewedFile {
                path: phar(),
                sha256: PHAR_SHA.into(),
            },
            php_ini: None,
            php_version: "8.4.29".into(),
            composer_version: "2.11.4".into(),
            runtime_inventory_sha256: bundle().unwrap().1.unwrap(),
        },
        changes: vec![Change {
            id: "composer:.:require:psr/log".into(),
            category: "require".into(),
            name: "psr/log".into(),
            from: "3.0.0".into(),
            declared: "3.0.0".into(),
            target: "3.0.2".into(),
            update_type: "patch".into(),
        }],
        approved_public_names: catalogue.keys().cloned().collect(),
        registry: "https://repo.packagist.org/".into(),
    };
    let store = Store::new(&t.path().join("state")).unwrap();
    let source_bundle = match source_mode {
        SourceMode::Historical => None,
        SourceMode::Captured | SourceMode::CapturedRecovery => {
            Some(local_source_provider::tests::fixture_bundle(&store, &profile, false).unwrap())
        }
        SourceMode::DirectCi => {
            Some(local_source_provider::tests::fixture_bundle(&store, &profile, true).unwrap())
        }
    };
    if let Some(b) = source_bundle.as_ref() {
        catalogue = b.catalogue.clone();
    }
    let sources = match source_bundle.as_ref() {
        Some(b) => b.sources.clone(),
        None => reviewed_fixture_sources(&catalogue).unwrap(),
    };
    let provider_preview_id = source_bundle.as_ref().map(|b| b.preview_id.clone());
    let key = scan::hash(
        &serde_json::to_vec(&(
            &profile,
            &fingerprint,
            &catalogue,
            &sources,
            &provider_preview_id,
        ))
        .unwrap(),
    );
    assert!(
        Binding::approve(
            profile.clone(),
            &catalogue,
            fingerprint.clone(),
            sources.clone(),
            provider_preview_id.clone(),
            "YES"
        )
        .is_err()
    );
    let binding = Binding::approve(
        profile,
        &catalogue,
        fingerprint.clone(),
        sources,
        provider_preview_id,
        &format!("TRUST LOCAL COMPOSER {}", &key[..12]),
    )
    .unwrap();
    // Exact source scope, signature phrase and profile are independently exercised
    // before any native manager is launched. No arbitrary browser proof.
    assert_eq!(
        local_profile::review_sources(&binding.profile, &catalogue, &binding.sources, (&m, &l))
            .unwrap()
            .len(),
        3
    );
    let mut bad = binding.sources.clone();
    bad[0].dist_url = "https://unexpected.invalid/archive.zip".into();
    assert!(local_profile::review_sources(&binding.profile, &catalogue, &bad, (&m, &l)).is_err());
    let mut bad = binding.sources.clone();
    bad.push(bad[0].clone());
    assert!(local_profile::review_sources(&binding.profile, &catalogue, &bad, (&m, &l)).is_err());
    let mut bad = binding.sources.clone();
    bad.pop();
    assert!(local_profile::review_sources(&binding.profile, &catalogue, &bad, (&m, &l)).is_err());
    let mut bad = binding.clone();
    bad.sources[0].archive_sha256 = "0".repeat(64);
    assert!(bad.verify(&catalogue, &runtime, &scope, &m, &l).is_err());
    let id = store.put(COMPOSER_LOCAL_FIXTURE, &binding).unwrap();
    if portal {
        high_level::portal_local::exercise(
            &store,
            &t.path().join("state"),
            &repo,
            &catalogue,
            &fingerprint,
            &id,
            [&m, &l],
            source_bundle.as_ref(),
            matches!(source_mode, SourceMode::CapturedRecovery),
        )
        .unwrap();
        return;
    }
    let high = if high_level {
        Some(high_level::prepare(&store, &repo, &catalogue, &fingerprint, &id).unwrap())
    } else {
        None
    };
    let reopened: Binding = store.get(COMPOSER_LOCAL_FIXTURE, &id).unwrap();
    let _prepared = reopened
        .verify(&catalogue, &runtime, &scope, &m, &l)
        .unwrap();
    let mut changed = reopened.clone();
    changed.profile.registry = "https://unexpected.invalid/".into();
    assert!(
        changed
            .verify(&catalogue, &runtime, &scope, &m, &l)
            .is_err()
    );
    // The isolated real native resolver uses only the fixed offline catalog.
    let job = t.path().join("resolve-job");
    fs::create_dir(&job).unwrap();
    let env = runtime.env(&job).unwrap();
    configure_reviewed_home(&job, &reopened, (&m, &l), &catalogue, true).unwrap();
    assert_eq!(
        env.get(&OsString::from("COMPOSER_DISABLE_NETWORK")),
        Some(&OsString::from("1"))
    );
    let cwd = job.join("snapshot");
    fs::create_dir(&cwd).unwrap();
    let ([nm, nl], delta) = native_resolution(
        &runtime,
        &cwd,
        &env,
        &fingerprint,
        &reopened,
        (&m, &l),
        &catalogue,
    )
    .unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].after.as_deref(), Some("3.0.2"));
    frozen(
        &runtime,
        &catalogue,
        &t.path().join("baseline"),
        [&m, &l],
        "3.0.0",
        &fingerprint,
    )
    .unwrap();
    frozen(
        &runtime,
        &catalogue,
        &t.path().join("candidate"),
        [&nm, &nl],
        "3.0.2",
        &fingerprint,
    )
    .unwrap();
    assert_eq!(regular_bytes(&repo.join("composer.json")).unwrap(), m);
    assert_eq!(regular_bytes(&repo.join("composer.lock")).unwrap(), l);
    let candidate = Candidate {
        mode: "local-native-fixture-v1".into(),
        binding: id.clone(),
        before: digest(&m, &l),
        after: digest(&nm, &nl),
        checks: vec![
            "frozen_install".into(),
            "validate_lock".into(),
            "platform_requirements".into(),
        ],
    };
    let cid = store.put(COMPOSER_LOCAL_FIXTURE, &candidate).unwrap();
    let signed: Candidate = store.get(COMPOSER_LOCAL_FIXTURE, &cid).unwrap();
    assert_eq!(signed, candidate);
    assert_eq!(signed.binding, id);
    if let Some(high) = high {
        high_level::exercise(
            &store,
            &t.path().join("state"),
            &t.path().join("high-level"),
            high,
            &runtime,
            &catalogue,
            &fingerprint,
            &cid,
            [&m, &l],
            [&nm, &nl],
        )
        .unwrap();
    } else {
        durable::exercise(
            &store,
            &t.path().join("state"),
            &repo,
            &cid,
            [&m, &l],
            [&nm, &nl],
        )
        .unwrap();
    }
    assert!(!repo.join("vendor").exists());
    assert!(!super::super::super::adapter_enabled(Adapter::ComposerRoot));
    eprintln!(
        "PASS distinct signed local trust; real offline Composer exact update, frozen baseline/candidate, semantic delta, durable shared-primitives interruption/reopen/recovery and complete apply"
    );
}

mod durable;

pub(crate) mod high_level;
