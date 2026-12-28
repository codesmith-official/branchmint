#![cfg(target_os = "linux")]
//! Explicit live npm QA: synthetic, disposable framework demos only.
//! No user checkout, secrets, private registries, notifications or external deployment.
//! Run on GitHub-hosted Linux with public registry reachability:
//! cargo test --locked --manifest-path native/Cargo.toml --test framework_matrix -- --ignored --nocapture --test-threads=1
use branchmint_native::{approval, project, resolution, state::Store, transaction};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

fn command(c: &mut Command) -> String {
    let o = c.output().expect("launch fixture command");
    assert!(
        o.status.success(),
        "{c:?}: {}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}
fn git(repo: &Path, args: &[&str]) -> String {
    command(Command::new("git").arg("-C").arg(repo).args(args))
}
fn npm(repo: &Path, root: &Path, args: &[&str]) -> String {
    let cfg = root.join("npmrc");
    if !cfg.exists() {
        fs::write(&cfg, "").unwrap();
    }
    command(
        Command::new("npm")
            .current_dir(repo)
            .args(args)
            .arg("--registry=https://registry.npmjs.org/")
            .arg("--ignore-scripts")
            .arg("--no-audit")
            .arg("--no-fund")
            .arg("--strict-ssl=true")
            .arg("--allow-git=none")
            .arg("--allow-remote=none")
            .arg("--allow-file=none")
            .arg("--allow-directory=none")
            .arg(format!("--userconfig={}", cfg.display()))
            .arg(format!("--cache={}", root.join("npm-cache").display()))
            .env("NEXT_TELEMETRY_DISABLED", "1"),
    )
}
fn smoke(repo: &Path) {
    command(
        Command::new("node")
            .current_dir(repo)
            .arg("smoke.mjs")
            .env("NEXT_TELEMETRY_DISABLED", "1"),
    );
}
fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn run_case(
    framework: &str,
    name: &str,
    manifest: &str,
    smoke_js: &str,
    upgrades: &[(&str, &str)],
) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let repo = root.join("repo");
    fs::create_dir(&repo).unwrap();
    fs::write(repo.join("package.json"), manifest).unwrap();
    fs::write(repo.join("smoke.mjs"), smoke_js).unwrap();
    fs::write(repo.join(".gitignore"), "node_modules/\n.next/\n").unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "BranchMint QA fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    npm(&repo, root, &["install", "--package-lock-only"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "Disposable framework fixture"]);
    let original_manifest = fs::read(repo.join("package.json")).unwrap();
    let original_lock = fs::read(repo.join("package-lock.json")).unwrap();
    let before: Value = serde_json::from_slice(&original_lock).unwrap();
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let state = Store::new(&root.join("state")).unwrap();
    let scope = if name == "angular" {
        vec!["@angular".to_owned()]
    } else {
        vec![]
    };
    let profile: project::Input = serde_json::from_value(json!({
      "id":name,"name":format!("{framework} disposable QA"),"repo":repo,
      "defaultBranch":"main","branches":["main"],"publicNpm":true,"allowedScopes":scope,
    }))
    .unwrap();
    project::save(&state, profile, false, &format!("REGISTER PROJECT {name}")).unwrap();
    let (scan_id, stored) = project::scan_project(&state, name, Some("main")).unwrap();
    assert_eq!(stored.report.framework, framework);
    assert_eq!(stored.report.ecosystem, "npm");
    assert_eq!(stored.report.scope.commit, commit);
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    let selected = upgrades
        .iter()
        .map(|(pkg, version)| {
            let row = stored
                .report
                .rows
                .iter()
                .find(|r| r.name.as_deref() == Some(*pkg))
                .expect("selected package row");
            assert!(row.actionable, "{framework} {pkg} not actionable: {row:?}");
            approval::Selection {
                id: row.id.clone(),
                target: Some((*version).into()),
            }
        })
        .collect::<Vec<_>>();
    let (plan_id, plan) = approval::create_plan(&state, &scan_id, &selected).unwrap();
    assert_eq!(plan.changes.len(), upgrades.len());
    assert!(approval::approve(&state, &plan_id, "APPROVE incorrect").is_err());
    // Tests emulate a human reviewing this synthetic fixture's exact phrase.
    let (receipt_id, _) =
        approval::approve(&state, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
    assert!(resolution::prepare(&state, &plan_id, &receipt_id, true, None).is_err());
    let (run_id, run) = resolution::prepare(
        &state,
        &plan_id,
        &receipt_id,
        true,
        Some(&format!("RUN TRUSTED CHECKS {}", &plan_id[..12])),
    )
    .unwrap();
    assert_eq!(run.status, "prepared", "{framework}: {run:?}");
    assert_eq!(run.validation.state, "passed", "{framework}: {run:?}");
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    assert!(transaction::apply(&state, &plan_id, &run_id, &repo, "APPLY incorrect").is_err());
    let applied = transaction::apply(
        &state,
        &plan_id,
        &run_id,
        &repo,
        &format!("APPLY {}", &run_id[..12]),
    )
    .unwrap();
    assert_eq!(applied.status, "applied_local");
    assert!(!applied.committed && !applied.pushed);
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), commit);
    assert_eq!(
        git(&repo, &["diff", "--name-only"]),
        "package-lock.json\npackage.json"
    );
    let after = read_json(&repo.join("package-lock.json"));
    let after_manifest = read_json(&repo.join("package.json"));
    let original: Value = serde_json::from_slice(&original_manifest).unwrap();
    for (pkg, target) in upgrades {
        assert_eq!(
            after["packages"][format!("node_modules/{pkg}")]["version"],
            *target
        );
        assert_eq!(after_manifest["dependencies"][*pkg], *target);
    }
    for (pkg, old) in original["dependencies"].as_object().unwrap() {
        if !upgrades.iter().any(|(p, _)| *p == pkg) {
            assert_eq!(after_manifest["dependencies"][pkg], *old);
            assert_eq!(
                after["packages"][format!("node_modules/{pkg}")]["version"],
                before["packages"][format!("node_modules/{pkg}")]["version"]
            );
        }
    }
    npm(&repo, root, &["ci"]);
    smoke(&repo);
    git(
        &repo,
        &["restore", "--", "package.json", "package-lock.json"],
    );
    assert_eq!(
        fs::read(repo.join("package.json")).unwrap(),
        original_manifest
    );
    assert_eq!(
        fs::read(repo.join("package-lock.json")).unwrap(),
        original_lock
    );
    npm(&repo, root, &["ci"]);
    smoke(&repo);
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    println!(
        "FRAMEWORK_QA_OK {framework} {upgrades:?}: register, scan, exact approval, isolated baseline+updated validation, modified files only, post-apply smoke, local fixture restore and smoke"
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_nextjs() {
    run_case(
        "Next.js",
        "nextjs",
        r####"{
  "name": "branchmint-qa-nextjs",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "next": "16.5.2",
    "react": "19.3.0",
    "react-dom": "19.3.0",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import next from 'next'; import React from 'react'; import {renderToStaticMarkup} from 'react-dom/server'; import isNumber from 'is-number';
assert.equal(typeof next,'function'); assert.match(renderToStaticMarkup(React.createElement('h1',null,'Next demo')),/Next demo/); assert.equal(isNumber('42'),true); console.log('Next.js + React SSR smoke passed');
"####,
        &[("next", "16.5.3")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_react() {
    run_case(
        "React",
        "react",
        r####"{
  "name": "branchmint-qa-react",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "react": "19.3.0",
    "react-dom": "19.3.0",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import React from 'react'; import {renderToStaticMarkup} from 'react-dom/server'; import isNumber from 'is-number';
assert.equal(renderToStaticMarkup(React.createElement('h1',null,'React demo')),'<h1>React demo</h1>'); assert.equal(isNumber('42'),true); console.log('React SSR smoke passed');
"####,
        &[("react", "19.3.1"), ("react-dom", "19.3.1")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_vue() {
    run_case(
        "Vue",
        "vue",
        r####"{
  "name": "branchmint-qa-vue",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "vue": "3.5.47",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import {createSSRApp,h} from 'vue'; import {renderToString} from 'vue/server-renderer'; import isNumber from 'is-number';
assert.match(await renderToString(createSSRApp({render:()=>h('h1','Vue demo')})),/Vue demo/); assert.equal(isNumber('42'),true); console.log('Vue SSR smoke passed');
"####,
        &[("vue", "3.5.48")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_angular() {
    run_case(
        "Angular",
        "angular",
        r####"{
  "name": "branchmint-qa-angular",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "@angular/core": "22.3.3",
    "@angular/compiler": "22.3.3",
    "rxjs": "7.8.2",
    "zone.js": "0.16.0",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import '@angular/compiler'; import {signal,computed,VERSION,Injector,InjectionToken} from '@angular/core'; import isNumber from 'is-number';
const count=signal(2),doubled=computed(()=>count()*2); assert.equal(doubled(),4); count.set(3); assert.equal(doubled(),6); const t=new InjectionToken('demo'); assert.equal(Injector.create({providers:[{provide:t,useValue:42}]}).get(t),42);assert.equal(isNumber('42'),true);console.log('Angular signals and dependency injection smoke passed',VERSION.full);
"####,
        &[("@angular/core", "22.3.4"), ("@angular/compiler", "22.3.4")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_svelte() {
    run_case(
        "Svelte",
        "svelte",
        r####"{
  "name": "branchmint-qa-svelte",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "svelte": "5.62.0",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import {compile} from 'svelte/compiler'; import isNumber from 'is-number';
const compiled=compile('<script>let count = 1;</script><h1>Hello {count}</h1>',{generate:'server'}); assert.match(compiled.js.code,/Hello/); assert.equal(isNumber('42'),true); console.log('Svelte compiler smoke passed');
"####,
        &[("svelte", "5.63.0")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_express() {
    run_case(
        "Express",
        "express",
        r####"{
  "name": "branchmint-qa-express",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "express": "5.2.1",
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict';import express from 'express';import isNumber from 'is-number';const app=express();app.get('/',(req,res)=>res.json({ok:true}));const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.on('listening',r));try{const response=await fetch('http://127.0.0.1:'+server.address().port);assert.equal(response.status,200);assert.deepEqual(await response.json(),{ok:true});assert.equal(isNumber('42'),true);console.log('Express HTTP smoke passed')}finally{await new Promise(r=>server.close(r))}
"####,
        &[("express", "5.3.0")],
    );
}

#[test]
#[ignore = "explicit public npm fixture; network and real package installs"]
fn qa_nodejs() {
    run_case(
        "Node.js/npm",
        "nodejs",
        r####"{
  "name": "branchmint-qa-nodejs",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "node smoke.mjs"
  },
  "dependencies": {
    "is-number": "6.0.0"
  }
}
"####,
        r####"import assert from 'node:assert/strict'; import isNumber from 'is-number'; assert.equal(isNumber('42'),true);assert.equal(isNumber('not numeric'),false);console.log('Node.js dependency smoke passed');
"####,
        &[("is-number", "7.0.0")],
    );
}

#[test]
#[ignore = "explicit public npm metadata mixed lock fixture"]
fn qa_mixed_public_leaf_draft() {
    use branchmint_native::mixed_npm;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let repo = root.join("repo");
    fs::create_dir(&repo).unwrap();
    let mut manifest = json!({"name":"bm-mixed-fixture","version":"1.0.0","private":true,"dependencies":{"picocolors":"1.1.0"}});
    fs::write(
        repo.join("package.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    npm(&repo, root, &["install", "--package-lock-only"]);
    let mut lock = read_json(&repo.join("package-lock.json"));
    manifest["dependencies"]["@hidden/private"] = json!("1.0.0");
    lock["packages"][""]["dependencies"]["@hidden/private"] = json!("1.0.0");
    let private = json!({"version":"1.0.0","resolved":"https://private.example.invalid/@hidden/private/-/private-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","license":"UNLICENSED"});
    lock["packages"]["node_modules/@hidden/private"] = private.clone();
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let lock_bytes = serde_json::to_vec_pretty(&lock).unwrap();
    fs::write(repo.join("package.json"), &manifest_bytes).unwrap();
    fs::write(repo.join("package-lock.json"), &lock_bytes).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "BranchMint QA fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "Mixed lock public-leaf fixture"]);
    let state = Store::new(&root.join("state")).unwrap();
    let profile:project::Input=serde_json::from_value(json!({"id":"mixed","name":"Mixed disposable QA","repo":repo,"defaultBranch":"main","branches":["main"],"publicNpm":true,"allowedScopes":[]})).unwrap();
    project::save(&state, profile, false, "REGISTER PROJECT mixed").unwrap();
    let (scan_id, stored) = project::scan_project(&state, "mixed", Some("main")).unwrap();
    let row = stored
        .report
        .rows
        .iter()
        .find(|r| r.name.as_deref() == Some("picocolors"))
        .unwrap();
    assert_eq!(row.latest.as_deref(), Some("1.1.1"));
    assert!(!row.actionable);
    let selection = approval::Selection {
        id: row.id.clone(),
        target: Some("1.1.1".into()),
    };
    assert!(approval::create_plan(&state, &scan_id, std::slice::from_ref(&selection)).is_err());
    let diagnostics = mixed_npm::diagnostics(&state, &scan_id, "mixed", "main").unwrap();
    assert_eq!(diagnostics["rows"], json!([row.id]));
    assert!(
        diagnostics["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["path"] == "node_modules/@hidden/private")
    );
    let review = mixed_npm::review(&state, &scan_id, "mixed", "main", &[selection]).unwrap();
    assert!(mixed_npm::preview(&state, &review.intent_id, "mixed", "main", "wrong").is_err());
    let preview = mixed_npm::preview(
        &state,
        &review.intent_id,
        "mixed",
        "main",
        &review.confirmation,
    )
    .unwrap();
    assert!(
        mixed_npm::preview(
            &state,
            &review.intent_id,
            "mixed",
            "main",
            &review.confirmation
        )
        .is_err()
    );
    let (mb, lb) = mixed_npm::draft_bytes(&state, &preview.draft_id, "mixed", "main").unwrap();
    let m: Value = serde_json::from_slice(&mb).unwrap();
    let l: Value = serde_json::from_slice(&lb).unwrap();
    assert_eq!(m["dependencies"]["picocolors"], "1.1.1");
    assert_eq!(l["packages"]["node_modules/picocolors"]["version"], "1.1.1");
    assert_eq!(l["packages"]["node_modules/@hidden/private"], private);
    assert_eq!(m["dependencies"]["@hidden/private"], "1.0.0");
    assert_eq!(fs::read(repo.join("package.json")).unwrap(), manifest_bytes);
    assert_eq!(
        fs::read(repo.join("package-lock.json")).unwrap(),
        lock_bytes
    );
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    println!(
        "MIXED_NPM_QA_OK exact public picocolors 1.1.0 -> 1.1.1 preview; private entry and checkout unchanged, normal apply blocked"
    );
}
