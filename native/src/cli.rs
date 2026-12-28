//! Interactive local CLI boundary. MCP never invokes these mutation commands.
use crate::{
    Result, approval, auto_delivery, compatibility, delivery, ignore, impact,
    notification_settings as notifications, outbox, project,
    provider::ProviderTransport,
    repository, resolution, scheduler,
    state::{self, Store},
    transaction,
    vault::{NativeBackend, Vault},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

pub const USAGE: &str = "branchmint-native local STATE_DIR COMMAND [args]\nprojects | project-save FILE [replace] | project-remove ID | project-scan ID [BRANCH] | latest-report ID [BRANCH] | history ID BRANCH | history-report ID BRANCH ATTEMPT\nmixed-draft-export PROJECT_ID BRANCH DRAFT_ID (review-only, local state)\nplan SCAN_ID SELECTIONS_JSON | approve PLAN_ID | prepare PLAN_ID RECEIPT_ID [validate] | apply RUN_ID WORKTREE | recover RUN_ID WORKTREE\nimpact PLAN_ID | repair-context RUN_ID | repair-propose RUN_ID PATCH_JSON | repair-preview CANDIDATE_ID | repair-validate CANDIDATE_ID | repair-apply REPAIR_ID WORKTREE | repair-recover REPAIR_ID WORKTREE\nignore SCAN_ID ROW_ID DAYS | unignore SCAN_ID ROW_ID DAYS\nnotifications-show | notifications-save JSON | notifications-preview PROJECT_ID | scheduler-status | scheduler-save PROJECT_ID HOURS enabled|disabled [BRANCH] | scheduler-tick [PROJECT_ID] | worker-tick | worker-watch\nstartup-status | startup-enable | startup-disable | connection-status PROJECT_ID | connection-save PROJECT_ID REFERENCE | connection-remove PROJECT_ID REFERENCE | delivery-status PROJECT_ID | delivery-send PROJECT_ID | auto-delivery-status PROJECT_ID | auto-delivery-save PROJECT_ID enabled|disabled\nshow scans|plans|receipts|runs|repair-candidates|repairs ID\nAll mutations require a locally reviewed confirmation. Worker only scans, checks separately opted-in plugin release metadata and sends previously authorized project notifications; no auto upgrades.";
fn print(v: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}
fn read<T: DeserializeOwned>(file: &str) -> Result<T> {
    let mut bytes = vec![];
    fs::File::open(file)?
        .take((repository::LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > repository::LIMIT {
        return Err("Input exceeds safety limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}
fn terminal() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "Local interactive terminal required; approval must not come from a model or a pipe"
                .into(),
        );
    }
    Ok(())
}
fn confirm(phrase: &str) -> Result<String> {
    terminal()?;
    print!("Type {phrase} to confirm: ");
    io::stdout().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    if response.trim() != phrase {
        return Err("Confirmation cancelled".into());
    }
    Ok(response.trim().into())
}
fn short(id: &str) -> Result<&str> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid content ID".into());
    }
    Ok(&id[..12])
}
fn toggle(s: &str) -> Result<bool> {
    match s {
        "enabled" => Ok(true),
        "disabled" => Ok(false),
        _ => Err("Choose enabled or disabled".into()),
    }
}
fn report_event(result: Result<outbox::Observe>) {
    match result {
        Ok(r) if r.status == "queued" => eprintln!("Notification event queued locally, not sent."),
        Ok(_) => {}
        Err(_) => eprintln!("Notification queue unavailable; dependency result unchanged."),
    }
}
fn vault(store: &Store) -> Arc<Vault> {
    Arc::new(Vault::new(store, Arc::new(NativeBackend)))
}
fn recipient(store: &Store, project_id: &str, reference: &str) -> Result<notifications::Recipient> {
    let (_, p) = project::get(store, project_id)?;
    let matches = p
        .notifications
        .settings
        .recipients
        .into_iter()
        .filter(|r| r.connection_ref.as_deref() == Some(reference))
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err("Connection reference must identify exactly one configured recipient".into());
    }
    Ok(matches.into_iter().next().ok_or("Recipient not found")?)
}
pub fn run(store: &Store, args: &[String]) -> Result<()> {
    let argv = args.iter().map(String::as_str).collect::<Vec<_>>();
    match argv.as_slice() {
        ["projects"] => {
            print(
                &project::list(store)?
                    .into_iter()
                    .map(|(_, p)| p)
                    .collect::<Vec<_>>(),
            )?;
        }
        ["project-save", file] | ["project-save", file, "replace"] => {
            let mut input: project::Input = read(file)?;
            let replace = argv.len() == 3;
            input.repo = dunce::canonicalize(&input.repo)?;
            let branches = repository::branches(&input.repo)?;
            if input.branches.iter().any(|b| !branches.contains(b)) {
                return Err("Choose exact existing local branches".into());
            }
            print(&input)?;
            let phrase = format!(
                "{} PROJECT {}",
                if replace { "REPLACE" } else { "REGISTER" },
                input.id
            );
            let response = confirm(&phrase)?;
            print(&project::save(store, input, replace, &response)?.1)?;
        }
        ["project-remove", id] => {
            print(&project::get(store, id)?.1)?;
            let response = confirm(&format!("REMOVE PROJECT {id}"))?;
            project::remove(store, id, &response)?;
            println!("Project removed from BranchMint; repository not changed.");
        }
        ["project-scan", id] | ["project-scan", id, _] => {
            let (scan_id, report) = project::scan_project(store, id, argv.get(2).copied())?;
            print(&json!({"scanId":scan_id,"stored":report}))?;
            report_event(outbox::observe_scan(store, &scan_id));
        }
        ["history", id, branch] => print(&crate::history::entries(store, id, branch)?)?,
        ["history-report", id, branch, attempt] => {
            print(&crate::history::detail(store, id, branch, attempt)?)?
        }
        ["latest-report", id] | ["latest-report", id, _] => {
            print(&project::latest_report(store, id, argv.get(2).copied())?)?
        }
        ["mixed-draft-export", project, branch, draft] => {
            eprintln!(
                "Exports only the review candidate into a new private BranchMint state folder. Does not modify the project or run checks. Candidate can include private local declarations; do not share it."
            );
            confirm(&format!("EXPORT MIXED DRAFT {}", short(draft)?))?;
            let (m, l) = crate::mixed_npm::draft_bytes(store, draft, project, branch)?;
            let (token, directory) = store.create_run_directory()?;
            store.write_run_artifact(&token, "package.json", &m)?;
            store.write_run_artifact(&token, "package-lock.json", &l)?;
            println!("Review-only candidate: {}", directory.display());
        }
        ["plan", id, file] => {
            let selected: Vec<approval::Selection> = read(file)?;
            let (plan_id, plan) = approval::create_plan(store, id, &selected)?;
            print(&json!({"planId":plan_id,"plan":plan}))?;
        }
        ["approve", id] => {
            let plan: approval::Plan = store.get(state::PLANS, id)?;
            approval::check_fresh(store, &plan)?;
            print(&plan)?;
            let response = confirm(&format!("APPROVE {}", short(id)?))?;
            let (receipt_id, receipt) = approval::approve(store, id, &response)?;
            print(&json!({"receiptId":receipt_id,"receipt":receipt}))?;
        }
        ["prepare", id, receipt] | ["prepare", id, receipt, "validate"] => {
            let plan = approval::verify(store, id, receipt)?;
            print(&plan)?;
            let validate = argv.len() == 4;
            let response = if validate {
                eprintln!(
                    "Trusted project scripts will run in an isolated snapshot; this is not a security sandbox."
                );
                Some(confirm(&format!("RUN TRUSTED CHECKS {}", short(id)?))?)
            } else {
                None
            };
            let (run_id, run) =
                resolution::prepare(store, id, receipt, validate, response.as_deref())?;
            print(&json!({"runId":run_id,"run":run}))?;
            if run.status != "prepared" {
                report_event(outbox::record_failure(store, &run_id));
            }
        }
        ["apply", id, worktree] | ["recover", id, worktree] => {
            let run: resolution::PreparedRun = store.get(state::RUNS, id)?;
            let plan: approval::Plan = store.get(state::PLANS, &run.plan_id)?;
            print(&json!({"plan":plan,"run":run,"worktree":worktree}))?;
            let phrase = if argv[0] == "recover" {
                "RECOVER"
            } else if run.validation.state == "passed" {
                "APPLY"
            } else {
                "APPLY UNVERIFIED"
            };
            let response = confirm(&format!("{phrase} {}", short(id)?))?;
            if argv[0] == "recover" {
                print(&transaction::recover(
                    store,
                    &run.plan_id,
                    id,
                    Path::new(worktree),
                    &response,
                )?)?;
            } else {
                print(&transaction::apply(
                    store,
                    &run.plan_id,
                    id,
                    Path::new(worktree),
                    &response,
                )?)?;
                report_event(outbox::record_applied(store, &run.plan_id, id));
            }
        }
        ["impact", id] => {
            let p: approval::Plan = store.get(state::PLANS, id)?;
            approval::check_fresh(store, &p)?;
            print(&impact::inspect(&p)?)?;
        }
        ["repair-context", id] => print(&compatibility::context(store, id)?)?,
        ["repair-propose", id, file] => {
            let edits: Vec<compatibility::EditRequest> = read(file)?;
            let (candidate_id, candidate) = compatibility::create_candidate(store, id, &edits)?;
            print(&json!({"candidateId":candidate_id,"candidate":candidate}))?;
        }
        ["repair-preview", id] => print(&compatibility::diff(store, id)?)?,
        ["repair-validate", id] => {
            print(&compatibility::diff(store, id)?)?;
            eprintln!(
                "Trusted project scripts will run. Review the exact source diff; preserve business logic."
            );
            let response = confirm(&format!("VALIDATE REPAIR {}", short(id)?))?;
            let (repair_id, repair) = compatibility::validate(store, id, &response)?;
            print(&json!({"repairId":repair_id,"repair":repair}))?;
        }
        ["repair-apply", id, worktree] | ["repair-recover", id, worktree] => {
            let repair: compatibility::RepairResult = store.get(state::REPAIRS, id)?;
            print(&json!({"repair":repair,"worktree":worktree}))?;
            let recover = argv[0] == "repair-recover";
            let response = confirm(&format!(
                "{} REPAIR {}",
                if recover { "RECOVER" } else { "APPLY" },
                short(id)?
            ))?;
            if recover {
                print(&transaction::recover_repair(
                    store,
                    id,
                    Path::new(worktree),
                    &response,
                )?)?;
            } else {
                print(&transaction::apply_repair(
                    store,
                    id,
                    Path::new(worktree),
                    &response,
                )?)?;
                report_event(outbox::record_repair(store, id));
            }
        }
        ["ignore", id, row, days] | ["unignore", id, row, days] => {
            let s: approval::StoredScan = store.get(state::SCANS, id)?;
            let selected = s
                .report
                .rows
                .iter()
                .find(|r| r.id == *row)
                .ok_or("Row not found")?;
            print(&selected)?;
            let undo = argv[0] == "unignore";
            confirm(&format!(
                "{} {row}",
                if undo { "UNIGNORE" } else { "IGNORE" }
            ))?;
            print(&ignore::change(store, id, row, days.parse()?, undo)?)?;
        }
        ["notifications-show"] => print(&notifications::defaults(store)?)?,
        ["notifications-save", file] => {
            let settings: notifications::Settings = read(file)?;
            notifications::validate(&settings)?;
            print(&settings)?;
            let response = confirm("SAVE GLOBAL NOTIFICATIONS")?;
            print(&notifications::save_defaults(store, settings, &response)?)?;
        }
        ["notifications-preview", id] => print(&outbox::preview(store, id)?)?,
        ["scheduler-status"] => {
            let mut result = vec![];
            for (b, _) in project::list(store)? {
                if let Some((_, s)) = scheduler::get(store, &b.id)? {
                    result.push(s);
                }
            }
            print(&result)?;
        }
        ["scheduler-save", id, hours, on] | ["scheduler-save", id, hours, on, _] => {
            let (b, p, branch) = project::select(store, id, argv.get(4).copied())?;
            let enabled = toggle(on)?;
            let interval = scheduler::interval(hours.parse()?)?;
            print(
                &json!({"project":p.id,"repo":p.repo,"branch":branch,"enabled":enabled,"intervalHours":interval}),
            )?;
            let response = confirm(&format!("SAVE SCHEDULE {id}"))?;
            print(&scheduler::configure(
                store,
                id,
                scheduler::Configure {
                    enabled,
                    branch: Some(&branch),
                    interval_hours: interval,
                    expected_project_digest: Some(&b.digest),
                    confirmation: &response,
                },
            )?)?;
        }
        ["scheduler-tick"] => print(&scheduler::tick(store)?)?,
        ["scheduler-tick", id] => print(&scheduler::run(store, id, false)?)?,
        ["worker-tick"] | ["worker-watch"] => {
            let _lease = store.operation_lease("checkpoints", "worker")?;
            let watcher = argv[0] == "worker-watch";
            let v = vault(store);
            loop {
                match auto_delivery::worker_tick(store, v.clone()) {
                    Ok(result) => print(&result)?,
                    Err(e) => {
                        if !watcher {
                            return Err(e);
                        }
                        eprintln!("Worker tick failed; retry at next interval: {e}");
                    }
                }
                if !watcher {
                    break;
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        ["startup-status"] | ["startup-enable"] | ["startup-disable"] => {
            let p = crate::startup::plan(store.root())?;
            let action = argv[0]
                .strip_prefix("startup-")
                .ok_or("Startup action required")?;
            let response = if action == "status" {
                String::new()
            } else {
                print(&p)?;
                confirm(&format!("{} BRANCHMINT STARTUP", action.to_uppercase()))?
            };
            print(&crate::startup::manage(&p, action, &response)?)?;
        }
        ["connection-status", id] => {
            let (_, p) = project::get(store, id)?;
            let v = vault(store);
            let status=p.notifications.settings.recipients.iter().map(|r|json!({"channel":r.channel,"destination":r.destination,"reference":r.connection_ref,"connected":v.ready(r)})).collect::<Vec<_>>();
            print(&status)?;
        }
        ["connection-save", id, reference] => {
            let r = recipient(store, id, reference)?;
            print(&r)?;
            let response = confirm(&format!("SAVE CONNECTION {reference}"))?;
            let secret = rpassword::prompt_password("Enter connection secret (hidden): ")?;
            vault(store).save(&r, &secret, &response)?;
            println!(
                "Connection stored in OS credential vault. No secret written to report or state JSON."
            );
        }
        ["connection-remove", id, reference] => {
            let r = recipient(store, id, reference)?;
            print(&r)?;
            let response = confirm(&format!("REMOVE CONNECTION {reference}"))?;
            vault(store).remove(&r, &response)?;
        }
        ["delivery-status", id] => print(&delivery::history(store, id)?)?,
        ["delivery-send", id] => {
            let (binding, _) = project::get(store, id)?;
            print(&outbox::preview(store, id)?)?;
            let response = confirm(&format!("DELIVER PROJECT {id}"))?;
            let v = vault(store);
            print(&delivery::dispatch(
                store,
                id,
                Arc::new(ProviderTransport::new(v.clone())),
                delivery::Options {
                    confirmation: &response,
                    expected_project_digest: Some(&binding.digest),
                    timeout_ms: 15_000,
                    automatic: false,
                },
                &|r| v.ready(r),
            )?)?;
        }
        ["auto-delivery-status", id] => print(&auto_delivery::get(store, id)?.map(|(_, p)| p))?,
        ["auto-delivery-save", id, on] => {
            let v = vault(store);
            let enabled = toggle(on)?;
            let scope = auto_delivery::preview(store, &v, id)?;
            let (_, profile) = project::get(store, id)?;
            let recipients = profile
                .notifications
                .settings
                .recipients
                .iter()
                .filter(|r| {
                    outbox::recipient_key(r)
                        .is_ok_and(|key| scope.recipients.iter().any(|t| t.recipient_id == key))
                })
                .collect::<Vec<_>>();
            print(
                &json!({"enabled":enabled,"project":profile.id,"recipients":recipients,"events":profile.notifications.settings.events}),
            )?;
            let response = confirm(&format!(
                "{} AUTO DELIVERY {id}",
                if enabled { "ENABLE" } else { "DISABLE" }
            ))?;
            print(&auto_delivery::configure(
                store,
                &v,
                id,
                auto_delivery::Configure {
                    enabled,
                    confirmation: &response,
                    expected_project_digest: Some(&scope.project.digest),
                    expected_config_digest: Some(&scope.config_digest),
                },
            )?)?;
        }
        ["show", kind, id]
            if [
                state::SCANS,
                state::PLANS,
                state::RECEIPTS,
                state::RUNS,
                state::REPAIR_CANDIDATES,
                state::REPAIRS,
            ]
            .contains(kind) =>
        {
            print(&store.get::<Value>(kind, id)?)?
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
