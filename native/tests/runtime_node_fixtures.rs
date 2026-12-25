//! Offline verification of actual unmodified published-registry synthetic
//! runtime outputs captured 2026-12-24. No package managers/network executed.
use branchmint_native::{
    alternative_node::{
        Lock,
        upgrade::{self as alt, Manager, PublicProof, PublicProofs},
    },
    approval::Change,
    scan, upgrade_pnpm,
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24")
}
fn read(manager: &str, phase: &str, file: &str) -> Vec<u8> {
    fs::read(root().join(manager).join(format!("{phase}-{file}"))).unwrap()
}
fn changes() -> Vec<Change> {
    vec![Change {
        id: "dependencies:is-number".into(),
        category: "dependencies".into(),
        name: "is-number".into(),
        from: "6.0.0".into(),
        declared: "6.0.0".into(),
        target: "7.0.0".into(),
        update_type: "major".into(),
    }]
}
fn proofs() -> (upgrade_pnpm::Catalog, PublicProofs) {
    let catalog: upgrade_pnpm::Catalog =
        serde_json::from_slice(&fs::read(root().join("proofs.json")).unwrap()).unwrap();
    let npm_proofs = catalog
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
    (catalog, npm_proofs)
}
#[test]
fn captured_locks_match_exact_runtime_receipts() {
    let rows: Value =
        serde_json::from_slice(&fs::read(root().join("lock-receipts.json")).unwrap()).unwrap();
    for row in rows.as_array().unwrap() {
        let m = row["manager"].as_str().unwrap();
        let lock = row["lock"].as_str().unwrap();
        for phase in ["before", "after"] {
            let expected = row[format!("{phase}_sha256")].as_str().unwrap();
            assert_eq!(scan::hash(&read(m, phase, lock)), expected);
        }
    }
}
#[test]
fn actual_pnpm9_yarn_classic_bun_v2_pure_verification() {
    let (p, a) = proofs();
    let changes = changes();
    let delta = upgrade_pnpm::verify_pair(
        &read("pnpm9", "before", "manifest.json"),
        &read("pnpm9", "before", "pnpm-lock.yaml"),
        &read("pnpm9", "after", "manifest.json"),
        &read("pnpm9", "after", "pnpm-lock.yaml"),
        &changes,
        &p,
    )
    .unwrap();
    assert!(
        delta
            .iter()
            .any(|d| d.path == "importers/./dependencies/is-number"
                && d.after.as_deref() == Some("7.0.0"))
    );
    let before = read("yarn-classic", "before", "yarn.lock");
    let after = read("yarn-classic", "after", "yarn.lock");
    let m = read("yarn-classic", "before", "manifest.json");
    let nm = read("yarn-classic", "after", "manifest.json");
    assert!(
        !alt::verify_pair(&m, &before, &nm, &after, &changes, Manager::Yarn, &a)
            .unwrap()
            .is_empty()
    );
    let tamper = String::from_utf8(after.clone())
        .unwrap()
        .replace("7535345b896734d5f80c4d06c50955527a14f12b", &"0".repeat(40));
    assert!(
        alt::verify_pair(
            &m,
            &before,
            &nm,
            tamper.as_bytes(),
            &changes,
            Manager::Yarn,
            &a
        )
        .is_err()
    );
    let before = read("bun", "before", "bun.lock");
    let after = read("bun", "after", "bun.lock");
    assert_eq!(Lock::bun(&before).unwrap().kind, "bun-text-v2");
    assert!(
        !alt::verify_pair(
            &read("bun", "before", "manifest.json"),
            &before,
            &read("bun", "after", "manifest.json"),
            &after,
            &changes,
            Manager::Bun,
            &a
        )
        .unwrap()
        .is_empty()
    );
    let wrong = String::from_utf8(after)
        .unwrap()
        .replace("\"configVersion\": 1", "\"configVersion\": 2");
    assert!(Lock::bun(wrong.as_bytes()).is_err());
}
#[test]
fn actual_berry_generation10_reports_but_strict_upgrade_stays_blocked() {
    let (_, proof) = proofs();
    let m = read("yarn-berry", "before", "manifest.json");
    let nm = read("yarn-berry", "after", "manifest.json");
    let before = read("yarn-berry", "before", "yarn.lock");
    let after = read("yarn-berry", "after", "yarn.lock");
    let lock = Lock::yarn(&before).unwrap();
    assert_eq!(
        lock.direct("dependencies", "is-number", &Value::String("6.0.0".into()))
            .unwrap()
            .version,
        "6.0.0"
    );
    assert!(
        !alt::verify_structure_pair(&m, &before, &nm, &after, &changes(), Manager::Yarn)
            .unwrap()
            .is_empty()
    );
    assert!(
        alt::verify_pair(&m, &before, &nm, &after, &changes(), Manager::Yarn, &proof)
            .unwrap_err()
            .to_string()
            .contains("cache checksum")
    );
}
