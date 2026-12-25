//! Structural regression against SHA-verified reconstructed actual synthetic
//! .NET SDK 10.0.405 outputs. Raw logs lost; revocation remains unresolved.
use branchmint_native::{approval::Change, nuget_upgrade, scan};
use std::{fs, path::Path};
#[test]
fn actual_sdk_exact_project_lock_shape_stays_provenance_blocked() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-nuget-10.0.405");
    let read = |phase: &str, file: &str| fs::read(root.join(phase).join(file)).unwrap();
    let m = read("baseline", "Fixture.csproj");
    let l = read("baseline", "packages.lock.json");
    let nm = read("candidate", "Fixture.csproj");
    let nl = read("candidate", "packages.lock.json");
    assert_eq!(
        scan::hash(&m),
        "7500dece6a233abbecce95044dd6cc95acc7f92680268eaa9dcd85739641a3e4"
    );
    assert_eq!(
        scan::hash(&l),
        "35852851d28fa3589ca1f53e168635ed89612d23915ed099a72ff2021d5288d7"
    );
    assert_eq!(
        scan::hash(&nm),
        "a39d3e1a9963a7743c0081684522a9af0c4f800496b952035f5a04a4f1afca70"
    );
    assert_eq!(
        scan::hash(&nl),
        "1208c0a0f6b4261e9301a500094df989420a7a0149a0be890854517b925f9a0b"
    );
    let changes = [Change {
        id: "nuget:Fixture.csproj:net10.0:newtonsoft.json".into(),
        category: "Direct · net10.0".into(),
        name: "Newtonsoft.Json".into(),
        from: "13.0.3".into(),
        declared: "[13.0.3, 13.0.3]".into(),
        target: "13.0.4".into(),
        update_type: "patch".into(),
    }];
    assert_eq!(
        nuget_upgrade::prepare_manifest("Fixture.csproj", &m, &l, &changes).unwrap(),
        nm
    );
    let delta = nuget_upgrade::inspect_candidate_pair("Fixture.csproj", &m, &l, &nm, &nl, &changes)
        .unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].after.as_deref(), Some("13.0.4"));
    assert!(nuget_upgrade::verify_pair("Fixture.csproj", &m, &l, &nm, &nl, &changes).is_err());
}

/// Only explicitly authorized public synthetic package. Never runs in ordinary
/// offline test suite and never consults a user's repository or package names.
#[test]
#[ignore = "live public Newtonsoft.Json synthetic lookup only; explicitly authorize"]
fn live_public_newtonsoft_gzip_registration_and_report() {
    use branchmint_native::{
        composer, nuget,
        registry::NugetRegistry,
        repository,
        scan::{self, Lookup, ScanLookups},
    };
    let metadata = NugetRegistry::default().fetch("newtonsoft.json").unwrap();
    let versions = metadata["versions"].as_array().unwrap();
    for target in ["13.0.3", "13.0.4"] {
        assert!(versions.iter().any(|v| {
            v["id"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("newtonsoft.json"))
                && v["version"] == target
                && v["listed"] == true
        }));
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/runtime-nuget-10.0.405/baseline");
    let t = tempfile::tempdir().unwrap();
    let repo = t.path();
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Synthetic"],
        vec!["config", "user.email", "fixture@example.invalid"],
    ] {
        repository::git(repo, &args).unwrap();
    }
    for file in ["Fixture.csproj", "packages.lock.json"] {
        fs::write(repo.join(file), fs::read(fixture.join(file)).unwrap()).unwrap();
    }
    repository::git(repo, &["add", "Fixture.csproj", "packages.lock.json"]).unwrap();
    repository::git(repo, &["commit", "-m", "synthetic public fixture"]).unwrap();
    let allowed = ["newtonsoft.json".to_owned()];
    let fetch = |name: &str| {
        assert_eq!(name, "newtonsoft.json");
        Ok(metadata.clone())
    };
    let report = scan::scan_with_lookups(
        repo,
        "main",
        false,
        ScanLookups {
            root: Lookup::None,
            composer: composer::Lookup::None,
            nested: Lookup::None,
            yarn: Lookup::None,
            bun: Lookup::None,
            nuget: nuget::Lookup::Authorized {
                allowed_packages: &allowed,
                fetch: &fetch,
            },
        },
    )
    .unwrap();
    let row = &report.nuget_reports[0].rows[0];
    assert_eq!(row.name, "Newtonsoft.Json");
    assert_eq!(row.locked.as_deref(), Some("13.0.3"));
    assert_eq!(row.status, "update_available");
    assert_eq!(row.registry_evidence, "nuget_public_listed_only");
    assert!(!row.actionable && row.recommended.is_none());
    println!(
        "Verified public NuGet synthetic Newtonsoft.Json report: {} -> listed stable {:?}; no apply authorization",
        row.locked.as_deref().unwrap(),
        row.latest
    );
}
