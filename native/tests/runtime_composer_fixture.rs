//! Offline pure proof of exact authentic public Composer solver outputs.
//! Raw package metadata is public source; no live updater or user data.
use branchmint_native::{approval::Change, composer::FixtureCatalog, composer_update, scan};
use std::{fs, path::Path};
#[test]
fn authentic_psr_capture_matches_exact_public_source_and_selected_change() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-composer-2.11.4");
    let read = |f: &str| fs::read(root.join(f)).unwrap();
    let m = read("baseline-composer.json");
    let l = read("baseline-composer.lock");
    let nm = read("composer.json");
    let nl = read("composer.lock");
    assert_eq!(
        scan::hash(&m),
        "8674fa1d95fcdfafcd16d55cf0292a44327f922fd60fd80e223ddc6033df84d5"
    );
    assert_eq!(
        scan::hash(&l),
        "7c59b7566031a9fd680806f2475b7205130b156d2886b69b874ecf1eb8726341"
    );
    assert_eq!(
        scan::hash(&nm),
        "64a179f4f6621d88198c4286b6d64ca3d925844ed4d26f79feff78f5d772784e"
    );
    assert_eq!(
        scan::hash(&nl),
        "db032ec24a284a2f496771ca4e67dd32baecdc91dd3c33211af2c907895417c8"
    );
    let proof: FixtureCatalog = serde_json::from_slice(&read("proofs.json")).unwrap();
    let changes = [Change {
        id: "composer:.:require:psr/log".into(),
        category: "require".into(),
        name: "psr/log".into(),
        from: "3.0.0".into(),
        declared: "3.0.0".into(),
        target: "3.0.2".into(),
        update_type: "patch".into(),
    }];
    let d = composer_update::verify_pair(&m, &l, &nm, &nl, &changes, &proof).unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].after.as_deref(), Some("3.0.2"));
    let wrong = String::from_utf8(nl.clone())
        .unwrap()
        .replace("3.x-dev", "9.x-dev");
    assert!(composer_update::verify_pair(&m, &l, &nm, wrong.as_bytes(), &changes, &proof).is_err());
}
