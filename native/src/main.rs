#![forbid(unsafe_code)]
//! Development-only read-only entrypoint. No installation or update mutations.
use branchmint_native::{
    Result, mcp, npm,
    registry::PublicRegistry,
    repository,
    scan::{self, Catalog, Lookup},
    setup,
    state::Store,
};
use std::{
    env, fs,
    io::{IsTerminal, Read, Write},
    path::PathBuf,
};
fn default_state() -> Result<PathBuf> {
    let parent = if cfg!(windows) {
        PathBuf::from(env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA unavailable")?)
            .join("CodeSmith")
            .join("BranchMint")
    } else if cfg!(target_os = "macos") {
        PathBuf::from(env::var_os("HOME").ok_or("HOME unavailable")?)
            .join("Library")
            .join("Application Support")
            .join("CodeSmith")
            .join("BranchMint")
    } else {
        let base = env::var_os("XDG_STATE_HOME").map(PathBuf::from).unwrap_or(
            PathBuf::from(env::var_os("HOME").ok_or("HOME unavailable")?)
                .join(".local")
                .join("state"),
        );
        base.join("branchmint")
    };
    if !parent.is_absolute() {
        return Err("Default state directory must be absolute".into());
    }
    fs::create_dir_all(&parent)?;
    let parent = dunce::canonicalize(parent)?;
    Ok(parent.join("native-state"))
}
fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let cmd=args.next().ok_or("Usage: branchmint-native branches REPO | scan REPO BRANCH [--working-tree] [--offline-catalog FILE | --public-npm [--allow-scope @scope | --allow-package name]]")?;
    if cmd == "--help" || cmd == "help" {
        println!("{}", branchmint_native::cli::USAGE);
        println!(
            "Additional commands: portal STATE_DIR DIST, host-portal DIST, mcp STATE_DIR [--workspace PATH] [--project ID ...], setup-draft STATE_DIR REQUEST_JSON, setup-confirm STATE_DIR DRAFT_ID, branches REPO, scan REPO BRANCH [--public-npm | --offline-catalog FILE]"
        );
        return Ok(());
    }
    if cmd == "--version" {
        println!("BranchMint {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if cmd == "local" {
        let state_arg = args.next().ok_or("State directory required")?;
        let state_dir = if state_arg == "--default" {
            default_state()?
        } else {
            PathBuf::from(state_arg)
        };
        let rest = args
            .map(|arg| arg.into_string().map_err(|_| "Invalid argument encoding"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return branchmint_native::cli::run(&Store::new(&state_dir)?, &rest);
    }
    if cmd == "host-local" {
        let rest = args
            .map(|arg| arg.into_string().map_err(|_| "Invalid argument encoding"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return branchmint_native::cli::run(&Store::new(&default_state()?)?, &rest);
    }
    if cmd == "portal" || cmd == "host-portal" {
        let state_dir = if cmd == "host-portal" {
            default_state()?
        } else {
            PathBuf::from(args.next().ok_or("State directory required")?)
        };
        let assets = PathBuf::from(args.next().ok_or("React dist directory required")?);
        if args.next().is_some() {
            return Err("Unexpected portal arguments".into());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return runtime.block_on(branchmint_native::portal::serve(
            Store::new(&state_dir)?,
            &assets,
        ));
    }
    if cmd == "host-mcp" {
        if args.next().is_some() {
            return Err("host-mcp takes no arguments".into());
        }
        let workspace = env::var_os("CLAUDE_PROJECT_DIR")
            .map(PathBuf::from)
            .unwrap_or(env::current_dir()?);
        // Projectless chat is onboarding-only; the human can select a repo in
        // the local portal. Never guess an accessible workspace from plugin files.
        let root = repository::current_workspace(&workspace)
            .ok()
            .map(|w| w.repo);
        let store = Store::new(&default_state()?)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return runtime.block_on(mcp::serve_host(store, root));
    }
    if cmd == "mcp" {
        let state_arg = args.next().ok_or("State directory required")?;
        let state_dir = if state_arg == "--default" {
            default_state()?
        } else {
            PathBuf::from(state_arg)
        };
        let mut workspace = None;
        let mut projects = Vec::new();
        while let Some(arg) = args.next() {
            if arg == "--workspace" && workspace.is_none() {
                workspace = Some(PathBuf::from(args.next().ok_or("Workspace path required")?));
            } else if arg == "--project" {
                projects.push(
                    args.next()
                        .ok_or("Project ID required")?
                        .into_string()
                        .map_err(|_| "Invalid project ID")?,
                );
            } else {
                return Err("Use mcp STATE_DIR [--workspace PATH] [--project ID ...]".into());
            }
        }
        let store = Store::new(&state_dir)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return runtime.block_on(mcp::serve(store, workspace.as_deref(), &projects));
    }
    if cmd == "setup-draft" || cmd == "setup-confirm" {
        let state_arg = args.next().ok_or("State directory required")?;
        let state_dir = if state_arg == "--default" {
            default_state()?
        } else {
            PathBuf::from(state_arg)
        };
        let store = Store::new(&state_dir)?;
        let value = args
            .next()
            .ok_or("Request JSON file or setup draft ID required")?;
        if args.next().is_some() {
            return Err("Unexpected arguments".into());
        }
        if cmd == "setup-draft" {
            let mut bytes = Vec::new();
            fs::File::open(PathBuf::from(value))?
                .take((repository::LIMIT + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > repository::LIMIT {
                return Err("Request exceeds safety limit".into());
            }
            let request: setup::Request = serde_json::from_slice(&bytes)?;
            let (id, draft) = setup::draft(&store, request)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({"draftId":id,"draft":draft}))?
            );
        } else {
            let id = value.into_string().map_err(|_| "Invalid setup draft ID")?;
            let draft = setup::get(&store, &id)?;
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                return Err("Local interactive terminal required for confirmation".into());
            }
            println!("{}", serde_json::to_string_pretty(&draft)?);
            print!(
                "After verifying the exact repo, branch, schedule and recipients, type CONFIGURE {}: ",
                &id[..12]
            );
            std::io::stdout().flush()?;
            let mut response = String::new();
            std::io::stdin().read_line(&mut response)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&setup::confirm(&store, &id, response.trim())?)?
            );
        }
        return Ok(());
    }
    let repo = PathBuf::from(args.next().ok_or("Repository path required")?);
    if cmd == "branches" {
        if args.next().is_some() {
            return Err("Unexpected arguments".into());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&repository::branches(&repo)?)?
        );
        return Ok(());
    }
    if cmd != "scan" {
        return Err("Only development read-only branches and scan commands are available".into());
    }
    let branch = args
        .next()
        .ok_or("Branch required")?
        .into_string()
        .map_err(|_| "Invalid branch encoding")?;
    let mut working = false;
    let mut catalog = None;
    let mut public = false;
    let mut scopes = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--working-tree" && !working {
            working = true;
        } else if arg == "--public-npm" && !public {
            public = true;
        } else if arg == "--allow-scope" {
            let scope = args
                .next()
                .ok_or("Scope required")?
                .into_string()
                .map_err(|_| "Invalid scope encoding")?;
            if !scope.starts_with('@')
                || !npm::package_name(&format!("{scope}/example"))
                || scopes.contains(&scope)
            {
                return Err("Invalid or duplicate scope".into());
            }
            scopes.push(scope);
        } else if arg == "--allow-package" {
            let name = args
                .next()
                .ok_or("Package name required")?
                .into_string()
                .map_err(|_| "Invalid package encoding")?;
            if !npm::package_name(&name) || scopes.contains(&name) {
                return Err("Invalid or duplicate package name".into());
            }
            scopes.push(name);
        } else if arg == "--offline-catalog" && catalog.is_none() {
            let file = PathBuf::from(args.next().ok_or("Catalog file required")?);
            let mut bytes = Vec::new();
            fs::File::open(file)?
                .take((repository::LIMIT + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > repository::LIMIT {
                return Err("Catalog exceeds safety limit".into());
            }
            catalog = Some(serde_json::from_slice::<Catalog>(&bytes)?);
        } else {
            return Err("Unexpected arguments".into());
        }
    }
    if public && catalog.is_some() || !public && !scopes.is_empty() {
        return Err("Choose one lookup mode; scopes require explicit public npm opt-in".into());
    }
    let registry = public.then(PublicRegistry::default);
    let fetch = |name: &str| {
        registry
            .as_ref()
            .expect("public client initialized")
            .fetch(name)
    };
    let lookup = if public {
        Lookup::Public {
            allowed_scopes: &scopes,
            fetch: &fetch,
        }
    } else {
        catalog
            .as_ref()
            .map(Lookup::Offline)
            .unwrap_or(Lookup::None)
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&scan::scan(&repo, &branch, working, lookup)?)?
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("BranchMint native preview: {e}");
        std::process::exit(1);
    }
}
