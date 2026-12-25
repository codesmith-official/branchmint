use base64::{Engine, engine::general_purpose::STANDARD};
use branchmint_native::{
    npm, repository,
    scan::{self, Catalog, Lookup, Metadata},
};
use serde_json::{Value, json};
use std::{cell::RefCell, fs, path::Path, process::Command};
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "Git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().into()
}
fn write(repo: &Path, name: &str, value: &Value) {
    fs::write(repo.join(name), serde_json::to_vec_pretty(value).unwrap()).unwrap();
}
fn manifest(version: &str) -> Value {
    json!({"name":"fixture","version":"1.0.0","private":true,"dependencies":{"is-number":format!("^{version}")},"devDependencies":{"is-buffer":"2.0.5"}})
}
fn lock(m: &Value, version: &str) -> Value {
    let sri = format!("sha512-{}", STANDARD.encode([0u8; 64]));
    json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"],"devDependencies":m["devDependencies"]},"node_modules/is-number":{"version":version,"resolved":format!("https://registry.npmjs.org/is-number/-/is-number-{version}.tgz"),"integrity":sri},"node_modules/is-buffer":{"version":"2.0.5","resolved":"https://registry.npmjs.org/is-buffer/-/is-buffer-2.0.5.tgz","integrity":sri}}})
}
fn setup() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    git(r, &["init", "-b", "main"]);
    git(r, &["config", "user.name", "Fixture"]);
    git(r, &["config", "user.email", "fixture@example.invalid"]);
    let m = manifest("6.0.0");
    write(r, "package.json", &m);
    write(r, "package-lock.json", &lock(&m, "6.0.0"));
    git(r, &["add", "."]);
    git(r, &["commit", "-m", "main"]);
    git(r, &["switch", "-c", "feature"]);
    let m = manifest("5.0.0");
    write(r, "package.json", &m);
    write(r, "package-lock.json", &lock(&m, "5.0.0"));
    git(r, &["add", "."]);
    git(r, &["commit", "-m", "feature"]);
    git(r, &["switch", "main"]);
    d
}
fn catalog() -> Catalog {
    serde_json::from_value(json!({"is-number":{"versions":["5.0.0","5.1.0","6.0.0","7.0.0","8.0.0-beta.1"],"latest":"7.0.0"},"is-buffer":{"versions":["2.0.5"],"latest":"2.0.5"}})).unwrap()
}
#[test]
fn branch_and_working_tree_isolation() {
    let d = setup();
    let r = d.path();
    fs::write(r.join("dirty"), "keep").unwrap();
    let before = git(r, &["status", "--porcelain"]);
    let c = catalog();
    let a = scan::scan(r, "main", false, Lookup::Offline(&c)).unwrap();
    let b = scan::scan(r, "feature", false, Lookup::Offline(&c)).unwrap();
    assert_eq!(a.rows[0].locked.as_deref(), Some("6.0.0"));
    assert_eq!(b.rows[0].locked.as_deref(), Some("5.0.0"));
    assert_eq!(b.rows[0].wanted.as_deref(), Some("5.1.0"));
    assert_eq!(b.rows[0].latest.as_deref(), Some("7.0.0"));
    assert_eq!(b.rows[0].update_type.as_deref(), Some("minor"));
    assert!(b.rows[0].actionable);
    assert_eq!(
        b.rows[0].allowed_targets.as_ref().unwrap(),
        &["5.1.0", "7.0.0"]
    );
    assert_eq!(git(r, &["branch", "--show-current"]), "main");
    assert_eq!(git(r, &["status", "--porcelain"]), before);
    assert!(scan::scan(r, "feature", true, Lookup::Offline(&c)).is_err());
    let m = manifest("7.0.0");
    write(r, "package.json", &m);
    write(r, "package-lock.json", &lock(&m, "7.0.0"));
    let w = scan::scan(r, "main", true, Lookup::Offline(&c)).unwrap();
    assert_eq!(w.rows[0].locked.as_deref(), Some("7.0.0"));
    assert!(w.rows.iter().all(|row| !row.actionable));
    assert_eq!(repository::branches(r).unwrap(), vec!["feature", "main"]);
    assert!(repository::scope(r, "refs/heads/main").is_err());
}
#[test]
fn incomplete_and_no_permission_fail_closed() {
    let d = setup();
    let mut c = catalog();
    c.get_mut("is-number").unwrap().latest = Some("9.9.9".into());
    let report = scan::scan(d.path(), "feature", false, Lookup::Offline(&c)).unwrap();
    assert_eq!(report.rows[0].status, "unknown");
    assert!(!report.rows[0].actionable);
    assert_eq!(report.summary.unchecked, 1);
    let report = scan::scan(d.path(), "feature", false, Lookup::None).unwrap();
    assert_eq!(report.summary.unchecked, 2);
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.reason_code.as_deref() == Some("registry_not_authorized"))
    );
}
#[test]
fn custom_registry_does_not_disclose_names() {
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    fs::write(
        r.join(".npmrc"),
        "registry=https://private.example.invalid\n",
    )
    .unwrap();
    git(r, &["add", ".npmrc"]);
    git(r, &["commit", "-m", "registry"]);
    let calls = RefCell::new(Vec::<String>::new());
    let fetch = |name: &str| {
        calls.borrow_mut().push(name.into());
        Ok(Metadata {
            versions: vec![],
            latest: None,
            source: None,
        })
    };
    let report = scan::scan(
        r,
        "feature",
        false,
        Lookup::Public {
            allowed_scopes: &[],
            fetch: &fetch,
        },
    )
    .unwrap();
    assert!(calls.borrow().is_empty());
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.registry_evidence == "custom_config" && !r.actionable)
    );
}
#[test]
fn malformed_direct_dependencies_and_override_limits() {
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    let mut m = manifest("5.0.0");
    m["optionalDependencies"] = json!([]);
    write(r, "package.json", &m);
    git(r, &["add", "package.json"]);
    git(r, &["commit", "-m", "invalid dependency category"]);
    let c = catalog();
    assert!(
        scan::scan(r, "feature", false, Lookup::Offline(&c))
            .unwrap()
            .rows
            .iter()
            .all(|r| !r.actionable)
    );
    m["overrides"] = Value::Object(
        (0..501)
            .map(|i| (format!("package-{i}"), json!("1.0.0")))
            .collect(),
    );
    write(r, "package.json", &m);
    git(r, &["add", "package.json"]);
    git(r, &["commit", "-m", "many overrides"]);
    assert!(
        scan::scan(r, "feature", false, Lookup::Offline(&c))
            .unwrap_err()
            .to_string()
            .contains("Override tree exceeds")
    );
}
#[test]
fn npm_provenance_and_lock_are_required() {
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    let m = manifest("5.0.0");
    let mut l = lock(&m, "5.0.0");
    l["packages"]["node_modules/is-number"]["resolved"] =
        json!("https://private.example.invalid/is-number/-/is-number-5.0.0.tgz");
    write(r, "package-lock.json", &l);
    git(r, &["add", "package-lock.json"]);
    git(r, &["commit", "-m", "private"]);
    let calls = RefCell::new(Vec::<String>::new());
    let c = catalog();
    let fetch = |name: &str| {
        calls.borrow_mut().push(name.into());
        Ok(c[name].clone())
    };
    let report = scan::scan(
        r,
        "feature",
        false,
        Lookup::Public {
            allowed_scopes: &[],
            fetch: &fetch,
        },
    )
    .unwrap();
    assert_eq!(&*calls.borrow(), &["is-buffer"]);
    assert!(report.rows.iter().all(|r| !r.actionable));
    assert_eq!(npm::index(&l).get("is-number"), Some(&"non_public"));
}

#[test]
fn approval_exact_targets_and_stale_receipts() {
    use branchmint_native::{
        approval::{self, Selection},
        state::Store,
    };
    let d = setup();
    let r = d.path();
    let state_dir = tempfile::tempdir().unwrap();
    let store = Store::new(&state_dir.path().join("state")).unwrap();
    let c = catalog();
    let (scan_id, _) =
        approval::scan_and_store(&store, r, "feature", false, Lookup::Offline(&c)).unwrap();
    let selected = Selection {
        id: "dependencies:is-number".into(),
        target: Some("7.0.0".into()),
    };
    let bad = Selection {
        id: selected.id.clone(),
        target: Some("8.0.0".into()),
    };
    assert!(approval::create_plan(&store, &scan_id, &[bad]).is_err());
    assert!(
        approval::create_plan(&store, &scan_id, &[selected.clone(), selected.clone()]).is_err()
    );
    let (plan_id, p) = approval::create_plan(&store, &scan_id, &[selected]).unwrap();
    assert_eq!(p.changes.len(), 1);
    assert_eq!(p.changes[0].target, "7.0.0");
    assert_eq!(p.changes[0].from, "5.0.0");
    assert_eq!(p.changes[0].update_type, "major");
    assert!(approval::approve(&store, &plan_id, "APPROVE incorrect").is_err());
    let (receipt_id, _) =
        approval::approve(&store, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
    assert_eq!(approval::verify(&store, &plan_id, &receipt_id).unwrap(), p);
    assert_eq!(git(r, &["branch", "--show-current"]), "main");
    assert!(git(r, &["status", "--porcelain"]).is_empty());
    git(r, &["switch", "feature"]);
    fs::write(r.join("changed"), "moved").unwrap();
    git(r, &["add", "changed"]);
    git(r, &["commit", "-m", "advance selected branch"]);
    assert!(approval::verify(&store, &plan_id, &receipt_id).is_err());
}
#[test]
fn approval_working_tree_and_unchecked_are_not_approvable() {
    use branchmint_native::{
        approval::{self, Selection},
        state::Store,
    };
    let d = setup();
    let state_dir = tempfile::tempdir().unwrap();
    let store = Store::new(&state_dir.path().join("state")).unwrap();
    let c = catalog();
    let sel = Selection {
        id: "dependencies:is-number".into(),
        target: None,
    };
    let (id, _) =
        approval::scan_and_store(&store, d.path(), "main", true, Lookup::Offline(&c)).unwrap();
    assert!(approval::create_plan(&store, &id, std::slice::from_ref(&sel)).is_err());
    let (id, _) =
        approval::scan_and_store(&store, d.path(), "feature", false, Lookup::None).unwrap();
    assert!(approval::create_plan(&store, &id, &[sel]).is_err());
}

#[test]
fn isolated_snapshot_preserves_selected_branch_and_rejects_nonempty_dest() {
    use branchmint_native::snapshot;
    let d = setup();
    let r = d.path();
    let source = repository::scope(r, "feature").unwrap();
    let out = tempfile::tempdir().unwrap();
    assert_eq!(snapshot::copy(&source, out.path()).unwrap(), 2);
    let m: Value =
        serde_json::from_slice(&fs::read(out.path().join("package.json")).unwrap()).unwrap();
    assert_eq!(m["dependencies"]["is-number"], "^5.0.0");
    assert_eq!(git(r, &["branch", "--show-current"]), "main");
    assert!(git(r, &["status", "--porcelain"]).is_empty());
    assert!(snapshot::copy(&source, out.path()).is_err());
    let mut forged = source.clone();
    forged.commit = "--help".into();
    let another = tempfile::tempdir().unwrap();
    assert!(snapshot::copy(&forged, another.path()).is_err());
    assert!(fs::read_dir(another.path()).unwrap().next().is_none());
}
#[test]
fn isolated_snapshot_blocks_tracked_npm_config() {
    use branchmint_native::snapshot;
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    fs::write(
        r.join(".npmrc"),
        "registry=https://private.example.invalid\n",
    )
    .unwrap();
    git(r, &["add", ".npmrc"]);
    git(r, &["commit", "-m", "config"]);
    let source = repository::scope(r, "feature").unwrap();
    let out = tempfile::tempdir().unwrap();
    assert!(snapshot::copy(&source, out.path()).is_err());
    assert!(fs::read_dir(out.path()).unwrap().next().is_none());
}

#[test]
fn direct_impact_only_approved_package_source_paths() {
    use branchmint_native::{
        approval::{self, Selection},
        impact,
        state::Store,
    };
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    fs::create_dir_all(r.join("src")).unwrap();
    fs::create_dir_all(r.join("tests")).unwrap();
    fs::write(
        r.join("src/adapter.js"),
        "const isNumber=require('is-number');\n",
    )
    .unwrap();
    fs::write(
        r.join("src/other.js"),
        "const isBuffer=require('is-buffer');\n",
    )
    .unwrap();
    fs::write(r.join("tests/fixture.js"), "require('is-number');").unwrap();
    fs::write(r.join("src/adapter.test.js"), "require('is-number');").unwrap();
    git(r, &["add", "."]);
    git(r, &["commit", "-m", "impact"]);
    let state = tempfile::tempdir().unwrap();
    let store = Store::new(&state.path().join("state")).unwrap();
    let c = catalog();
    let (scan_id, _) =
        approval::scan_and_store(&store, r, "feature", false, Lookup::Offline(&c)).unwrap();
    let (_, p) = approval::create_plan(
        &store,
        &scan_id,
        &[Selection {
            id: "dependencies:is-number".into(),
            target: None,
        }],
    )
    .unwrap();
    let result = impact::inspect(&p).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].package, "is-number");
    assert_eq!(result[0].paths, ["src/adapter.js"]);
    assert_eq!(result[0].status, "matched");
}

#[test]
fn current_workspace_detects_nested_repo_and_detached_head() {
    let d = setup();
    let r = d.path();
    let nested = r.join("src");
    fs::create_dir(&nested).unwrap();
    let found = repository::current_workspace(&nested).unwrap();
    assert_eq!(found.repo, dunce::canonicalize(r).unwrap());
    assert_eq!(found.branch.as_deref(), Some("main"));
    assert!(!found.detached);
    let head = git(r, &["rev-parse", "HEAD"]);
    git(r, &["checkout", "--detach", &head]);
    let detached = repository::current_workspace(&nested).unwrap();
    assert!(detached.detached);
    assert!(detached.branch.is_none());
    assert!(repository::current_workspace(&r.join("missing")).is_err());
}

#[test]
fn chat_setup_validates_exact_branch_and_requires_fresh_local_confirmation() {
    use branchmint_native::{project, scheduler, setup as config, state::Store};
    let d = setup();
    let repo = dunce::canonicalize(d.path()).unwrap();
    let state = tempfile::tempdir().unwrap();
    let store = Store::new(&state.path().join("native-state")).unwrap();
    let detected = config::inspect(None, Some(&repo), None).unwrap();
    assert_eq!(detected.current_branch.as_deref(), Some("main"));
    assert_eq!(detected.selected_branch.as_deref(), Some("main"));
    let explicit = config::inspect(Some(&repo), None, Some("feature")).unwrap();
    assert_eq!(explicit.selected_branch.as_deref(), Some("feature"));
    assert_eq!(explicit.status, "valid");
    assert_eq!(
        config::inspect(Some(&repo), None, Some("testing"))
            .unwrap()
            .status,
        "branch_not_found"
    );
    assert!(config::inspect(Some(&repo.join("missing")), None, None).is_err());
    let req = config::Request {
        project_id: "fixture-setup".into(),
        name: "Fixture".into(),
        repo: Some(repo.clone()),
        workspace: None,
        branch: Some("feature".into()),
        automatic_check: true,
        interval_hours: 1,
        public_npm: true,
        public_composer_packages: vec![],
        public_nested_npm: false,
        public_yarn_packages: vec![],
        public_bun_packages: vec![],
        public_nuget_packages: vec![],
        allowed_scopes: vec![],
        notifications: None,
        replace: false,
    };
    let (id, draft) = config::draft(&store, req.clone()).unwrap();
    assert_eq!(draft.inspection.selected_branch.as_deref(), Some("feature"));
    assert!(project::get(&store, "fixture-setup").is_err());
    assert!(config::confirm(&store, &id, "wrong").is_err());
    let confirmed = config::confirm(&store, &id, &format!("CONFIGURE {}", &id[..12])).unwrap();
    assert_eq!(confirmed.project.default_branch, "feature");
    assert!(confirmed.schedule.enabled);
    assert_eq!(
        scheduler::get(&store, "fixture-setup")
            .unwrap()
            .unwrap()
            .1
            .interval_hours,
        1
    );
    assert!(config::confirm(&store, &id, &format!("CONFIGURE {}", &id[..12])).is_err());
    assert_eq!(git(&repo, &["branch", "--show-current"]), "main");
    let mut replace = req;
    replace.replace = true;
    let (id, _) = config::draft(&store, replace.clone()).unwrap();
    replace.name = "Another change".into();
    let (new_id, _) = config::draft(&store, replace).unwrap();
    config::confirm(&store, &new_id, &format!("CONFIGURE {}", &new_id[..12])).unwrap();
    assert!(config::confirm(&store, &id, &format!("CONFIGURE {}", &id[..12])).is_err());
    git(&repo, &["switch", "--detach"]);
    let detached = config::inspect(None, Some(&repo), None).unwrap();
    assert_eq!(detached.status, "branch_required");
    assert!(detached.selected_branch.is_none());
}

#[test]
fn native_mcp_official_sdk_stdio_scope_and_chat_setup() {
    use branchmint_native::{project, state::Store};
    let d = setup();
    let repo = dunce::canonicalize(d.path()).unwrap();
    git(&repo, &["switch", "feature"]);
    add_mixed_fixture(&repo);
    add_additional_ecosystems(&repo);
    git(&repo, &["switch", "main"]);
    let state = tempfile::tempdir().unwrap();
    let state_dir = state.path().join("state");
    let store = Store::new(&state_dir).unwrap();
    project::save(
        &store,
        project::Input {
            id: "fixture".into(),
            name: "Fixture".into(),
            repo: repo.clone(),
            default_branch: "feature".into(),
            branches: vec!["feature".into()],
            public_npm: false,
            public_composer_packages: vec![],
            public_nested_npm: false,
            public_yarn_packages: vec![],
            public_bun_packages: vec![],
            public_nuget_packages: vec![],
            allowed_scopes: vec![],
            notifications: None,
        },
        false,
        "REGISTER PROJECT fixture",
    )
    .unwrap();
    let result = Command::new("node")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("mcp-smoke.mjs"))
        .arg(env!("CARGO_BIN_EXE_branchmint-native"))
        .arg(&state_dir)
        .arg(&repo)
        .arg(state.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "MCP SDK stdout: {} stderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(project::get(&store, "new-fixture").is_err());
    assert_eq!(git(&repo, &["branch", "--show-current"]), "main");
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
}

#[test]
fn native_cli_preserves_branch_and_refuses_pipe_approval() {
    use branchmint_native::{approval, project, state::Store};
    let d = setup();
    let repo = dunce::canonicalize(d.path()).unwrap();
    let state = tempfile::tempdir().unwrap();
    let state_path = state.path().join("state");
    let store = Store::new(&state_path).unwrap();
    let request = project::Input {
        id: "cli-fixture".into(),
        name: "CLI Fixture".into(),
        repo: repo.clone(),
        default_branch: "feature".into(),
        branches: vec!["feature".into()],
        public_npm: false,
        public_composer_packages: vec![],
        public_nested_npm: false,
        public_yarn_packages: vec![],
        public_bun_packages: vec![],
        public_nuget_packages: vec![],
        allowed_scopes: vec![],
        notifications: None,
    };
    project::save(&store, request, false, "REGISTER PROJECT cli-fixture").unwrap();
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_branchmint-native"))
            .arg("local")
            .arg(&state_path)
            .args(args)
            .output()
            .unwrap()
    };
    let listed = cli(&["projects"]);
    assert!(listed.status.success());
    let json: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(json[0]["defaultBranch"], "feature");
    let scanned = cli(&["project-scan", "cli-fixture"]);
    assert!(
        scanned.status.success(),
        "{}",
        String::from_utf8_lossy(&scanned.stderr)
    );
    assert!(
        !cli(&["project-scan", "cli-fixture", "main"])
            .status
            .success()
    );
    let latest = cli(&["latest-report", "cli-fixture"]);
    assert!(latest.status.success());
    let (scan_id, _) =
        approval::scan_and_store(&store, &repo, "feature", false, Lookup::Offline(&catalog()))
            .unwrap();
    let selected = state.path().join("selection.json");
    fs::write(
        &selected,
        r#"[{"id":"dependencies:is-number","target":"7.0.0"}]"#,
    )
    .unwrap();
    let result = cli(&["plan", &scan_id, selected.to_str().unwrap()]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let plan: Value = serde_json::from_slice(&result.stdout).unwrap();
    let id = plan["planId"].as_str().unwrap();
    let denied = cli(&["approve", id]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("interactive terminal"));
    assert_eq!(git(&repo, &["branch", "--show-current"]), "main");
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
}

#[test]
fn pnpm_v9_report_uses_selected_lock_and_explicit_public_names() {
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    fs::remove_file(r.join("package-lock.json")).unwrap();
    write(
        r,
        "package.json",
        &json!({"name":"fixture","private":true,"dependencies":{"is-number":"^5.0.0","is-buffer":"latest","@private/example":"1.0.0"}}),
    );
    let sri = format!("sha512-{}", STANDARD.encode([0u8; 64]));
    fs::write(
        r.join("pnpm-lock.yaml"),
        format!(
            r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      is-number:
        specifier: ^5.0.0
        version: 5.0.0(foo@1.0.0)
      is-buffer:
        specifier: latest
        version: 2.0.5
      '@private/example':
        specifier: 1.0.0
        version: 1.0.0
packages:
  is-number@5.0.0:
    resolution: {{integrity: {sri}}}
  is-buffer@2.0.5:
    resolution: {{integrity: {sri}}}
  '@private/example@1.0.0':
    resolution: {{tarball: 'https://private.example.invalid/pkg.tgz', integrity: {sri}}}
snapshots:
  is-number@5.0.0(foo@1.0.0): {{}}
  is-buffer@2.0.5: {{}}
  '@private/example@1.0.0': {{}}
"#
        ),
    )
    .unwrap();
    git(r, &["add", "-A"]);
    git(r, &["commit", "-m", "pnpm fixture"]);
    git(r, &["switch", "main"]);
    let c = catalog();
    let calls = RefCell::new(Vec::<String>::new());
    let fetch = |name: &str| {
        calls.borrow_mut().push(name.into());
        Ok(c[name].clone())
    };
    let report = scan::scan(
        r,
        "feature",
        false,
        Lookup::Public {
            allowed_scopes: &[],
            fetch: &fetch,
        },
    )
    .unwrap();
    assert_eq!(report.ecosystem, "pnpm");
    assert_eq!(
        report
            .rows
            .iter()
            .find(|r| r.name.as_deref() == Some("is-number"))
            .unwrap()
            .locked
            .as_deref(),
        Some("5.0.0")
    );
    assert!(calls.borrow().is_empty());
    let report = scan::scan(
        r,
        "feature",
        false,
        Lookup::Public {
            allowed_scopes: &["is-number".into(), "is-buffer".into(), "@private".into()],
            fetch: &fetch,
        },
    )
    .unwrap();
    assert_eq!(calls.borrow().len(), 2);
    let num = report
        .rows
        .iter()
        .find(|r| r.name.as_deref() == Some("is-number"))
        .unwrap();
    assert_eq!(num.wanted.as_deref(), Some("5.1.0"));
    assert_eq!(num.latest.as_deref(), Some("7.0.0"));
    assert_eq!(num.update_type.as_deref(), Some("minor"));
    let buffer = report
        .rows
        .iter()
        .find(|r| r.name.as_deref() == Some("is-buffer"))
        .unwrap();
    assert_eq!(buffer.latest.as_deref(), Some("2.0.5"));
    assert_eq!(report.summary.actionable, 0);
    assert_eq!(report.summary.unchecked, 1);
    assert_eq!(git(r, &["branch", "--show-current"]), "main");
    assert_eq!(git(r, &["status", "--porcelain"]), "");
}

fn mixed_composer_meta(version: &str, reference: &str) -> Value {
    let normalized = format!("{}.0", version.trim_start_matches('v'));
    json!({"name":"laravel/framework","version":version,"version_normalized":normalized,
        "source":{"type":"git","url":"https://github.com/laravel/framework.git","reference":reference},
        "dist":{"type":"zip","url":format!("https://api.github.com/repos/laravel/framework/zipball/{reference}"),"reference":reference}})
}
fn add_mixed_fixture(repo: &Path) {
    let old = mixed_composer_meta("v11.1.0", &"a".repeat(40));
    write(
        repo,
        "composer.json",
        &json!({"require":{"laravel/framework":"^11.0"}}),
    );
    write(
        repo,
        "composer.lock",
        &json!({"packages":[old],"packages-dev":[]}),
    );
    let front = repo.join("frontend");
    fs::create_dir_all(&front).unwrap();
    let m = manifest("6.0.0");
    write(&front, "package.json", &m);
    write(&front, "package-lock.json", &lock(&m, "6.0.0"));
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "mixed fixture"]);
}
fn composer_fixture() -> branchmint_native::composer::FixtureCatalog {
    let old = mixed_composer_meta("v11.1.0", &"a".repeat(40));
    let next = mixed_composer_meta("v11.2.0", &"b".repeat(40));
    let major = mixed_composer_meta("v12.0.0", &"c".repeat(40));
    std::collections::BTreeMap::from([(
        "laravel/framework".to_owned(),
        json!({"package":{"name":"laravel/framework","versions":{"v11.1.0":old,"v11.2.0":next,"v12.0.0":major}}}),
    )])
}
#[test]
fn mixed_report_scope_and_separate_permissions() {
    use branchmint_native::{approval, composer, state::Store};
    let d = setup();
    let r = d.path();
    let node = catalog();
    let php = composer_fixture();
    // Legacy Node-only report does not gain serialized fields; signed state
    // written in the previous version remains canonically identical.
    let legacy = scan::scan(r, "feature", false, Lookup::Offline(&node)).unwrap();
    let j = serde_json::to_value(&legacy).unwrap();
    for key in [
        "rootNode",
        "composerReports",
        "nugetReports",
        "nestedNpmReports",
        "coverageWarnings",
    ] {
        assert!(j.get(key).is_none(), "unexpected optional field {key}");
    }
    let round: scan::Report = serde_json::from_value(j).unwrap();
    assert_eq!(round, legacy);
    git(r, &["switch", "feature"]);
    add_mixed_fixture(r);
    git(r, &["switch", "main"]);
    let before = git(r, &["status", "--porcelain"]);
    let root_calls = RefCell::new(Vec::<String>::new());
    let fetch_root = |name: &str| {
        root_calls.borrow_mut().push(name.into());
        Ok(node.get(name).unwrap().clone())
    };
    let old_profile = scan::scan(
        r,
        "feature",
        false,
        Lookup::Public {
            allowed_scopes: &[],
            fetch: &fetch_root,
        },
    )
    .unwrap();
    assert_eq!(root_calls.borrow().len(), 2); // No implicit nested lookup.
    assert!(old_profile.root_complete() && !old_profile.complete());
    assert!(
        old_profile.composer_reports[0]
            .rows
            .iter()
            .all(|r| r.latest.is_none())
    );
    assert!(
        old_profile.nested_npm_reports[0]
            .rows
            .iter()
            .all(|r| r.latest.is_none())
    );
    let mixed = scan::scan_mixed(
        r,
        "feature",
        false,
        Lookup::Offline(&node),
        composer::Lookup::Fixture(&php),
        Lookup::Offline(&node),
    )
    .unwrap();
    assert!(mixed.root_node && mixed.root_complete() && mixed.complete());
    assert_eq!(mixed.rows[0].locked.as_deref(), Some("5.0.0"));
    let front = &mixed.nested_npm_reports[0];
    assert_eq!(front.root, "frontend");
    assert!(front.complete);
    assert_eq!(front.rows[0].locked.as_deref(), Some("6.0.0"));
    assert_eq!(front.rows[0].latest.as_deref(), Some("7.0.0"));
    assert!(
        front
            .rows
            .iter()
            .all(|r| !r.actionable && r.id.starts_with("nested-node:frontend:"))
    );
    let php = &mixed.composer_reports[0];
    assert_eq!(php.framework, "Laravel");
    assert_eq!(php.rows[0].locked.as_deref(), Some("v11.1.0"));
    assert_eq!(php.rows[0].wanted.as_deref(), Some("v11.2.0"));
    assert_eq!(php.rows[0].latest.as_deref(), Some("v12.0.0"));
    assert_eq!(mixed.aggregate_counts().total, 5);
    assert_eq!(mixed.aggregate_counts().updates, 3);
    assert_eq!(
        mixed.aggregate_counts().actionable,
        mixed.summary.actionable
    );
    let store_dir = tempfile::tempdir().unwrap();
    let store = Store::new(&store_dir.path().join("state")).unwrap();
    let (id, stored) =
        approval::scan_and_store(&store, r, "feature", false, Lookup::Offline(&node)).unwrap();
    for group_id in [
        &stored.report.composer_reports[0].rows[0].id,
        &stored.report.nested_npm_reports[0].rows[0].id,
    ] {
        assert!(
            approval::create_plan(
                &store,
                &id,
                &[approval::Selection {
                    id: group_id.clone(),
                    target: None
                }]
            )
            .is_err()
        );
    }
    assert_eq!(git(r, &["branch", "--show-current"]), "main");
    assert_eq!(git(r, &["status", "--porcelain"]), before);
}
#[test]
fn nested_only_and_custom_ancestor_guard() {
    use branchmint_native::composer;
    let d = setup();
    let r = d.path();
    let node = catalog();
    let php = composer_fixture();
    git(r, &["switch", "feature"]);
    add_mixed_fixture(r);
    // Only a synthetic temporary repository: remove root Node manifests so
    // a pure Composer + frontend child project must not require package.json.
    git(r, &["rm", "package.json", "package-lock.json"]);
    git(r, &["commit", "-m", "nested-only fixture"]);
    let no_root = scan::scan_mixed(
        r,
        "feature",
        false,
        Lookup::None,
        composer::Lookup::Fixture(&php),
        Lookup::Offline(&node),
    )
    .unwrap();
    assert!(!no_root.root_node && !no_root.root_complete());
    assert!(no_root.complete());
    assert!(no_root.rows.is_empty());
    assert_eq!(no_root.summary.total, 0);
    assert_eq!(no_root.aggregate_counts().updates, 2);
    let manifest = fs::read(r.join("composer.json")).unwrap();
    assert_eq!(no_root.source_digests.manifest, scan::hash(&manifest));
    assert_eq!(serde_json::to_value(&no_root).unwrap()["rootNode"], false);
    // An ancestor registry file blocks child disclosure, even if nested
    // permission was explicitly selected. No network function may be called.
    fs::write(r.join(".npmrc"), "registry=https://example.invalid/\n").unwrap();
    git(r, &["add", ".npmrc"]);
    git(r, &["commit", "-m", "custom ancestor fixture"]);
    let guarded = scan::scan_mixed(
        r,
        "feature",
        false,
        Lookup::None,
        composer::Lookup::None,
        Lookup::Public {
            allowed_scopes: &[],
            fetch: &|_| panic!("ancestor .npmrc must block nested lookup"),
        },
    )
    .unwrap();
    assert!(!guarded.complete());
    assert!(
        guarded.nested_npm_reports[0]
            .rows
            .iter()
            .all(|r| r.reason_code.as_deref() == Some("registry_provenance"))
    );
    assert!(guarded.composer_reports[0].rows[0].latest.is_none());
}

fn add_additional_ecosystems(repo: &Path) {
    let integrity = format!("sha512-{}", STANDARD.encode([0u8; 64]));
    for manager in ["yarn", "bun", "pnpm"] {
        let dir = repo.join(manager);
        fs::create_dir_all(&dir).unwrap();
        write(
            &dir,
            "package.json",
            &json!({"dependencies":{"is-number":"^6.0.0"},"packageManager":format!("{manager}@1.0.0")}),
        );
        match manager {
            "yarn" => fs::write(dir.join("yarn.lock"),format!("# yarn lockfile v1\n\nis-number@^6.0.0:\n  version \"6.0.0\"\n  resolved \"https://registry.yarnpkg.com/is-number/-/is-number-6.0.0.tgz#{}\"\n  integrity {integrity}\n","a".repeat(40))).unwrap(),
            "bun" => write(&dir,"bun.lock",&json!({"lockfileVersion":1,"workspaces":{"":{"dependencies":{"is-number":"^6.0.0"}}},"packages":{"is-number":["is-number@6.0.0","",{},integrity]}})),
            _ => fs::write(dir.join("pnpm-lock.yaml"),format!("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: ^6.0.0\n        version: 6.0.0\npackages:\n  is-number@6.0.0:\n    resolution: {{integrity: {integrity}}}\nsnapshots:\n  is-number@6.0.0: {{}}\n")).unwrap(),
        }
    }
    let dir = repo.join("dotnet");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("App.csproj"), "<Project />").unwrap();
    write(
        &dir,
        "packages.lock.json",
        &json!({"version":1,"dependencies":{"net8.0":{"Fixture.Package":{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","contentHash":STANDARD.encode([0u8;64])}}}}),
    );
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "additional ecosystem fixtures"]);
}

#[test]
fn six_ecosystems_exact_consent_and_dotnet_only_fallback() {
    use branchmint_native::{composer, nuget, scan::ScanLookups};
    let d = setup();
    let r = d.path();
    git(r, &["switch", "feature"]);
    add_mixed_fixture(r);
    add_additional_ecosystems(r);
    git(r, &["switch", "main"]);
    let node = catalog();
    let php = composer_fixture();
    let names = vec!["is-number".into()];
    let dotnet_names = vec!["fixture.package".into()];
    let yarn_calls = std::cell::Cell::new(0);
    let bun_calls = std::cell::Cell::new(0);
    let dotnet_calls = std::cell::Cell::new(0);
    let yarn_fetch = |n: &str| {
        assert_eq!(n, "is-number");
        yarn_calls.set(yarn_calls.get() + 1);
        Ok(node[n].clone())
    };
    let bun_fetch = |n: &str| {
        assert_eq!(n, "is-number");
        bun_calls.set(bun_calls.get() + 1);
        Ok(node[n].clone())
    };
    let dotnet_fetch = |n: &str| {
        assert_eq!(n, "fixture.package");
        dotnet_calls.set(dotnet_calls.get() + 1);
        Ok(
            json!({"versions":[{"id":n,"version":"1.0.0","listed":true},{"id":n,"version":"1.1.0","listed":true},{"id":n,"version":"2.0.0","listed":false}]}),
        )
    };
    let mixed = scan::scan_with_lookups(
        r,
        "feature",
        false,
        ScanLookups {
            root: Lookup::Offline(&node),
            composer: composer::Lookup::Fixture(&php),
            nested: Lookup::Offline(&node),
            yarn: Lookup::Public {
                allowed_scopes: &names,
                fetch: &yarn_fetch,
            },
            bun: Lookup::None,
            nuget: nuget::Lookup::Authorized {
                allowed_packages: &dotnet_names,
                fetch: &dotnet_fetch,
            },
        },
    )
    .unwrap();
    assert_eq!(mixed.aggregate_counts().total, 9);
    assert_eq!(mixed.nested_npm_reports.len(), 4);
    assert_eq!(mixed.nuget_reports.len(), 1);
    assert_eq!(yarn_calls.get(), 1);
    assert_eq!(bun_calls.get(), 0);
    assert_eq!(dotnet_calls.get(), 1);
    let group = |name: &str| {
        mixed
            .nested_npm_reports
            .iter()
            .find(|g| g.ecosystem == name)
            .unwrap()
    };
    assert_eq!(group("yarn").rows[0].latest.as_deref(), Some("7.0.0"));
    assert!(group("bun").rows[0].latest.is_none());
    assert_eq!(group("pnpm").rows[0].locked.as_deref(), Some("6.0.0"));
    assert!(
        mixed
            .nested_npm_reports
            .iter()
            .flat_map(|g| &g.rows)
            .all(|row| !row.actionable && row.allowed_targets.is_none())
    );
    assert_eq!(
        mixed.nuget_reports[0].rows[0].latest.as_deref(),
        Some("1.1.0")
    );
    assert!(mixed.nuget_reports[0].rows[0].recommended.is_none());
    assert!(!mixed.nuget_reports[0].rows[0].actionable);
    let b = scan::scan_with_lookups(
        r,
        "feature",
        false,
        ScanLookups {
            root: Lookup::None,
            composer: composer::Lookup::None,
            nested: Lookup::None,
            yarn: Lookup::None,
            bun: Lookup::Public {
                allowed_scopes: &names,
                fetch: &bun_fetch,
            },
            nuget: nuget::Lookup::None,
        },
    )
    .unwrap();
    assert_eq!(bun_calls.get(), 1);
    assert_eq!(yarn_calls.get(), 1);
    assert_eq!(dotnet_calls.get(), 1);
    assert!(
        b.nested_npm_reports
            .iter()
            .find(|g| g.ecosystem == "yarn")
            .unwrap()
            .rows[0]
            .latest
            .is_none()
    );
    assert_eq!(
        b.nested_npm_reports
            .iter()
            .find(|g| g.ecosystem == "bun")
            .unwrap()
            .rows[0]
            .latest
            .as_deref(),
        Some("7.0.0")
    );
    assert!(
        scan::scan(r, "main", false, Lookup::None)
            .unwrap()
            .nuget_reports
            .is_empty()
    );
    // A clean .NET-only repository gets its actual project/lock digests, not a synthetic npm manifest.
    git(r, &["switch", "feature"]);
    git(
        r,
        &[
            "rm",
            "-r",
            "package.json",
            "package-lock.json",
            "composer.json",
            "composer.lock",
            "frontend",
            "yarn",
            "bun",
            "pnpm",
        ],
    );
    git(r, &["commit", "-m", "dotnet only fixture"]);
    let dot = scan::scan(r, "feature", false, Lookup::None).unwrap();
    assert!(!dot.root_node);
    assert_eq!(dot.ecosystem, "nuget");
    assert_eq!(dot.aggregate_counts().total, 1);
    assert_eq!(
        dot.source_digests,
        dot.nuget_reports[0].source_digests.clone().unwrap()
    );
}

#[test]
fn malformed_root_yarn_rows_are_bounded_and_cannot_be_ignored() {
    use branchmint_native::{approval, state::Store};
    let d = setup();
    let repo = d.path();
    git(repo, &["rm", "package-lock.json"]);
    let invalid = format!("https://fixture.invalid/{}", "x".repeat(5000));
    fs::write(repo.join("package.json"),serde_json::to_vec(&serde_json::json!({"dependencies":{(invalid.clone()):"https://fixture.invalid/not-a-registry", "is-number":"^6.0.0"}})).unwrap()).unwrap();
    fs::write(
        repo.join("yarn.lock"),
        format!(
            r##"# yarn lockfile v1

"is-number@^6.0.0":
  version "6.0.0"
  resolved "https://registry.yarnpkg.com/is-number/-/is-number-6.0.0.tgz#{}"
  integrity sha512-{}
"##,
            "a".repeat(40),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 64])
        ),
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "unsafe key fixture"]);
    let report = scan::scan(repo, "main", false, Lookup::None).unwrap();
    assert_eq!(report.ecosystem, "yarn");
    assert!(report.rows.iter().all(|r| !r.actionable));
    let bad = report.rows.iter().find(|r| r.name.is_none()).unwrap();
    assert!(bad.id.len() < 120);
    assert!(bad.declared.is_null());
    assert!(
        !serde_json::to_string(bad)
            .unwrap()
            .contains("fixture.invalid")
    );
    let state = tempfile::tempdir().unwrap();
    let store = Store::new(&state.path().join("state")).unwrap();
    let (id, _) = approval::scan_and_store(&store, repo, "main", false, Lookup::None).unwrap();
    let error =
        branchmint_native::ignore::change_at(&store, &id, &bad.id, 7, false, 1).unwrap_err();
    assert!(error.to_string().contains("report-only"));
}

#[test]
fn empty_unsupported_bun_binary_lock_is_not_complete() {
    let d = setup();
    let repo = d.path();
    git(repo, &["rm", "package-lock.json"]);
    fs::write(repo.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    fs::write(
        repo.join("bun.lockb"),
        b"synthetic unsupported binary fixture",
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "unsupported Bun lock fixture"]);
    let report = scan::scan(repo, "main", false, Lookup::None).unwrap();
    assert_eq!(report.ecosystem, "bun");
    assert_eq!(report.summary.total, 0);
    assert!(report.root_coverage_incomplete);
    assert!(!report.root_complete());
    assert!(!report.complete());
}
