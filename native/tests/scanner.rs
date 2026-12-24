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
