//! Explicit user-scoped startup registration. No command executes during plan construction.
use crate::{Result, scan::hash};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub platform: String,
    pub name: String,
    pub executable: PathBuf,
    pub state_dir: PathBuf,
    pub working_dir: PathBuf,
    pub execute: Option<PathBuf>,
    pub arguments: Option<String>,
    pub file: Option<PathBuf>,
    pub content: Option<String>,
    pub home: Option<PathBuf>,
    pub uid: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub configured: bool,
    pub matches: bool,
    pub state: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub diagnostic: Option<String>,
}
fn text(path: &Path) -> Result<&str> {
    let v = path.to_str().ok_or("Startup path must be UTF-8")?;
    if v.chars().any(char::is_control) {
        return Err("Invalid startup path".into());
    }
    Ok(v)
}
fn xml(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn unit(v: &str) -> String {
    format!(
        "\"{}\"",
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    )
}
// WorkingDirectory is parsed as one literal path, not an ExecStart argument.
// systemd expands percent specifiers but not shell variables here.
fn unit_directory(v: &str) -> Result<String> {
    if v.ends_with(char::is_whitespace) || v.ends_with('\\') {
        return Err("Ambiguous systemd working directory".into());
    }
    Ok(v.replace('%', "%%"))
}
fn win(v: &str) -> Result<String> {
    if v.contains('"') {
        return Err("Invalid Windows startup path".into());
    }
    let end = v.chars().rev().take_while(|c| *c == '\\').count();
    Ok(format!("\"{v}{}\"", "\\".repeat(end)))
}
fn encoded(v: &str) -> String {
    STANDARD.encode(
        v.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}
fn build(
    platform: &str,
    executable: PathBuf,
    state_dir: PathBuf,
    home: Option<PathBuf>,
    uid: Option<u32>,
    system_root: Option<PathBuf>,
) -> Result<Plan> {
    if !executable.is_absolute() || !state_dir.is_absolute() {
        return Err("Startup paths must be absolute".into());
    }
    let exe = text(&executable)?;
    let state = text(&state_dir)?;
    let working_dir = executable
        .parent()
        .ok_or("Executable directory required")?
        .to_path_buf();
    let working = text(&working_dir)?;
    let id = hash(&serde_json::to_vec(&(exe, state))?);
    let suffix = &id[..16];
    let mut p = Plan {
        platform: platform.into(),
        name: format!("BranchMint-{suffix}"),
        executable: executable.clone(),
        state_dir: state_dir.clone(),
        working_dir: working_dir.clone(),
        execute: None,
        arguments: None,
        file: None,
        content: None,
        home: home.clone(),
        uid,
    };
    match platform {
        "windows" => {
            let args = format!("local {} worker-watch", win(state)?);
            let payload = STANDARD.encode(serde_json::to_vec(
                &serde_json::json!({"node":exe,"args":args,"workingDir":working}),
            )?);
            let launch = format!(
                "$ErrorActionPreference='Stop'\n$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')) | ConvertFrom-Json\n$child=Start-Process -FilePath $p.node -ArgumentList $p.args -WorkingDirectory $p.workingDir -WindowStyle Hidden -PassThru -Wait\nexit $child.ExitCode"
            );
            p.execute = Some(
                system_root
                    .ok_or("SystemRoot unavailable")?
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe"),
            );
            p.arguments = Some(format!(
                "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {}",
                encoded(&launch)
            ));
        }
        "macos" | "linux" => {
            let home = home.ok_or("User home required")?;
            if !home.is_absolute() || uid.is_none_or(|u| u == 0) {
                return Err("Non-root signed-in user required".into());
            }
            text(&home)?;
            let args = [exe, "local", state, "worker-watch"];
            if platform == "macos" {
                p.name = format!("com.codesmith.branchmint.{suffix}");
                p.file = Some(
                    home.join("Library")
                        .join("LaunchAgents")
                        .join(format!("{}.plist", p.name)),
                );
                let a = args
                    .iter()
                    .map(|v| format!("<string>{}</string>", xml(v)))
                    .collect::<String>();
                p.content = Some(format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{}</string>\n<key>ProgramArguments</key><array>{a}</array>\n<key>WorkingDirectory</key><string>{}</string>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>30</integer>\n</dict></plist>\n",
                    xml(&p.name),
                    xml(working)
                ));
            } else {
                p.name = format!("branchmint-{suffix}.service");
                p.file = Some(
                    home.join(".config")
                        .join("systemd")
                        .join("user")
                        .join(&p.name),
                );
                p.content = Some(format!(
                    "[Unit]\nDescription=BranchMint local worker\n\n[Service]\nType=simple\nExecStart={}\nWorkingDirectory={}\nRestart=on-failure\nRestartSec=30\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n",
                    args.iter().map(|v| unit(v)).collect::<Vec<_>>().join(" "),
                    unit_directory(working)?
                ));
            }
        }
        _ => return Err("Unsupported startup platform".into()),
    }
    Ok(p)
}
fn real(path: &Path, directory: bool) -> Result<PathBuf> {
    let p = dunce::canonicalize(path)?;
    let m = fs::symlink_metadata(&p)?;
    if m.file_type().is_symlink() || if directory { !m.is_dir() } else { !m.is_file() } {
        return Err("Invalid startup path".into());
    }
    Ok(p)
}
struct Output {
    success: bool,
    stdout: String,
    stderr: String,
}
fn run(command: &Path, args: &[&str], input: Option<&str>) -> Result<Output> {
    if !command.is_absolute() {
        return Err("Startup command must be absolute".into());
    }
    let mut out = tempfile::tempfile()?;
    let mut err = tempfile::tempfile()?;
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdout(Stdio::from(out.try_clone()?))
        .stderr(Stdio::from(err.try_clone()?))
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.spawn()?;
    if let Some(input) = input {
        child
            .stdin
            .take()
            .ok_or("Missing startup command stdin")?
            .write_all(input.as_bytes())?;
    }
    let status = match child.wait_timeout(Duration::from_secs(30))? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Startup command timed out; inspect status before retry".into());
        }
    };
    use std::io::{Seek, SeekFrom};
    fn contents(file: &mut fs::File) -> Result<String> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.take(65_537).read_to_end(&mut bytes)?;
        if bytes.len() > 65_536 {
            return Err("Startup command output exceeds limit".into());
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
    Ok(Output {
        success: status.success(),
        stdout: contents(&mut out)?,
        stderr: contents(&mut err)?,
    })
}
pub fn plan(state: &Path) -> Result<Plan> {
    let exe = real(&std::env::current_exe()?, false)?;
    let state = real(state, true)?;
    if cfg!(windows) {
        build(
            "windows",
            exe,
            state,
            None,
            None,
            Some(PathBuf::from(
                std::env::var_os("SystemRoot").ok_or("SystemRoot unavailable")?,
            )),
        )
    } else {
        let home = real(
            Path::new(&std::env::var_os("HOME").ok_or("HOME unavailable")?),
            true,
        )?;
        let uid = run(Path::new("/usr/bin/id"), &["-u"], None)?;
        if !uid.success {
            return Err("Cannot identify user session".into());
        }
        build(
            std::env::consts::OS,
            exe,
            state,
            Some(home),
            Some(uid.stdout.trim().parse()?),
            None,
        )
    }
}
fn ensure_dir(p: &Plan, create: bool) -> Result<bool> {
    let home = p.home.as_ref().ok_or("Home required")?;
    let dir = p
        .file
        .as_ref()
        .and_then(|x| x.parent())
        .ok_or("Startup file path required")?;
    let mut cursor = home.clone();
    for component in dir.strip_prefix(home)?.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err("Unsafe startup directory".into());
        }
        cursor.push(component);
        if !cursor.try_exists()? {
            if !create {
                return Ok(false);
            }
            fs::create_dir(&cursor)?;
        }
        let m = fs::symlink_metadata(&cursor)?;
        if !m.is_dir() || m.file_type().is_symlink() || dunce::canonicalize(&cursor)? != cursor {
            return Err("Unsafe startup directory".into());
        }
    }
    Ok(true)
}
fn matches(p: &Plan) -> Result<Option<bool>> {
    if !ensure_dir(p, false)? {
        return Ok(None);
    }
    let file = p.file.as_ref().ok_or("Startup file required")?;
    if !file.try_exists()? {
        return Ok(None);
    }
    let m = fs::symlink_metadata(file)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > 65_536 {
        return Err("Unsafe startup file".into());
    }
    Ok(Some(
        fs::read(file)?
            == p.content
                .as_deref()
                .ok_or("Startup content required")?
                .as_bytes(),
    ))
}
fn legacy_matches(p: &Plan) -> Result<bool> {
    if p.platform != "linux" || matches(p)? != Some(false) {
        return Ok(false);
    }
    let working = text(&p.working_dir)?;
    let current = p.content.as_deref().ok_or("Startup content required")?;
    let old = current.replacen(
        &format!("WorkingDirectory={}\n", unit_directory(working)?),
        &format!("WorkingDirectory={}\n", unit(working)),
        1,
    );
    Ok(old != current && fs::read(p.file.as_ref().ok_or("File required")?)? == old.as_bytes())
}
fn require(o: Output) -> Result<()> {
    if o.success {
        Ok(())
    } else {
        Err("User service operation failed; inspect startup status. No elevation requested.".into())
    }
}
type Executor<'a> = dyn Fn(&Path, &[&str], Option<&str>) -> Result<Output> + 'a;
fn inspect(p: &Plan, execute: &Executor<'_>) -> Result<(bool, bool)> {
    if p.platform == "macos" {
        let label = format!("gui/{}/{}", p.uid.ok_or("UID unavailable")?, p.name);
        let r = execute(Path::new("/bin/launchctl"), &["print", &label], None)?;
        if r.success {
            return Ok((true, true));
        }
        let msg = format!("{} {}", r.stdout, r.stderr).to_lowercase();
        if msg.contains("could not find service")
            || msg.contains("could not find specified service")
        {
            return Ok((false, false));
        }
        return Err("LaunchAgent status unavailable".into());
    }
    Err("Unsupported service inspection".into())
}

struct LinuxService {
    state: String,
    enabled: bool,
    loaded: bool,
    matches: bool,
    needs_reload: bool,
    diagnostic: Option<String>,
}
impl LinuxService {
    fn running(&self) -> bool {
        self.state == "running"
    }
    fn stopped(&self) -> bool {
        matches!(self.state.as_str(), "inactive" | "failed")
    }
    fn status(self, registered: bool, diagnostic: Option<&str>) -> Status {
        Status {
            configured: registered,
            matches: registered && self.matches,
            state: self.state,
            enabled: Some(self.enabled),
            diagnostic: diagnostic.map(str::to_owned).or(self.diagnostic),
        }
    }
}
fn unavailable(registered: bool, matched: bool, code: &str) -> Status {
    Status {
        configured: registered,
        matches: matched,
        state: "unavailable".into(),
        enabled: None,
        diagnostic: Some(code.into()),
    }
}
fn linux_command(execute: &Executor<'_>, args: &[&str]) -> Result<Output> {
    execute(Path::new("/usr/bin/systemctl"), args, None)
}
fn linux_inspect(p: &Plan, execute: &Executor<'_>) -> Result<LinuxService> {
    let result = linux_command(
        execute,
        &[
            "--user",
            "show",
            "--no-pager",
            "--all",
            "--property=LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainStatus,FragmentPath,DropInPaths,NeedDaemonReload",
            &p.name,
        ],
    )?;
    // Never return raw systemctl output (it can include private paths).
    let mut fields = std::collections::BTreeMap::new();
    for line in result.stdout.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err("Malformed service status".into());
        };
        if fields.insert(key, value).is_some() {
            return Err("Ambiguous service status".into());
        }
    }
    let read = |name| {
        fields
            .get(name)
            .copied()
            .ok_or("Service status property unavailable")
    };
    let load = read("LoadState")?;
    let active = read("ActiveState")?;
    let sub = read("SubState")?;
    let enabled = read("UnitFileState")?;
    let fragment = read("FragmentPath")?;
    let drop_ins = read("DropInPaths")?;
    let reload = read("NeedDaemonReload")?;
    if !matches!(reload, "yes" | "no") {
        return Err("Service reload status unavailable".into());
    }
    let loaded = load == "loaded";
    let bad_setting = load == "bad-setting";
    if (!result.success && !matches!(load, "not-found" | "bad-setting"))
        || !matches!(load, "loaded" | "not-found" | "bad-setting")
    {
        return Err("systemd user service status unavailable".into());
    }
    let matches = if loaded || bad_setting {
        p.file.as_ref().is_some_and(|f| Path::new(fragment) == f) && drop_ins.is_empty()
    } else {
        fragment.is_empty() && drop_ins.is_empty() && matches!(active, "inactive" | "failed")
    };
    if !matches!(enabled, "enabled" | "disabled" | "" | "not-found") {
        return Err("Unsupported systemd enablement state".into());
    }
    let state = match active {
        "active" if sub == "running" => "running",
        "active" => "active_not_running",
        "inactive" => "inactive",
        "failed" => "failed",
        "activating" => "activating",
        "deactivating" => "deactivating",
        "reloading" => "reloading",
        _ => return Err("Unrecognized systemd service state".into()),
    };
    let diagnostic = if !matches {
        Some("service_definition_conflict")
    } else if bad_setting {
        Some("service_bad_setting")
    } else if !loaded {
        Some("not_loaded")
    } else if reload == "yes" {
        Some("reload_required")
    } else if active == "failed" {
        // Only classify known failure results; never expose command output.
        Some(match read("Result")? {
            "exit-code" => "worker_exit",
            "start-limit-hit" => "start_limit",
            "timeout" | "watchdog" => "worker_timeout",
            "signal" | "core-dump" => "worker_signal",
            _ => "worker_failed",
        })
    } else if state == "active_not_running" {
        Some("worker_not_running")
    } else if state == "inactive" && enabled == "enabled" {
        Some("enabled_not_running")
    } else if state == "inactive" {
        Some("not_enabled")
    } else {
        None
    };
    Ok(LinuxService {
        state: state.into(),
        enabled: enabled == "enabled",
        loaded,
        matches,
        needs_reload: reload == "yes",
        diagnostic: diagnostic.map(str::to_owned),
    })
}
fn linux_manage(p: &Plan, action: &str, execute: &Executor<'_>) -> Result<Status> {
    let legacy = legacy_matches(p)?;
    let registered = match matches(p)? {
        Some(false) if legacy => true,
        Some(false) => {
            if action == "status" {
                return Ok(unavailable(true, false, "service_definition_conflict"));
            }
            return Err("Existing startup file conflicts; no change".into());
        }
        Some(true) => true,
        None => false,
    };
    let mut service = match linux_inspect(p, execute) {
        Ok(s) => s,
        Err(_) if action == "status" => {
            return Ok(unavailable(registered, false, "service_status_unavailable"));
        }
        Err(_) => return Err("systemd user service status unavailable; no change".into()),
    };
    if !service.matches
        || (!registered && (service.loaded || service.enabled || !service.stopped()))
    {
        if action == "status" {
            return Ok(unavailable(
                registered,
                false,
                "service_definition_conflict",
            ));
        }
        return Err("Existing startup service conflicts; no change".into());
    }
    if legacy {
        // Exact historical bytes plus exact loaded unit identity and no overrides
        // are required. Only explicit Enable/Start can repair the stopped unit.
        if !service.stopped() || service.diagnostic.as_deref() != Some("service_bad_setting") {
            return Err("Legacy unit status does not permit safe repair; no change".into());
        }
        if action == "status" {
            return Ok(service.status(true, Some("startup_repair_required")));
        }
        if !matches!(action, "enable" | "start") || !legacy_matches(p)? {
            return Err(
                "Repair the exact BranchMint unit with Start or Enable first; no change".into(),
            );
        }
        let file = p.file.as_ref().ok_or("File required")?;
        let mut replacement =
            tempfile::NamedTempFile::new_in(file.parent().ok_or("Startup directory required")?)?;
        replacement.write_all(p.content.as_deref().ok_or("Content required")?.as_bytes())?;
        replacement.as_file().sync_all()?;
        if !legacy_matches(p)? {
            return Err("Startup file changed; no repair".into());
        }
        replacement.persist(file)?;
        require(linux_command(execute, &["--user", "daemon-reload"])?)?;
        service = linux_inspect(p, execute)?;
        if !service.loaded || !service.matches || service.needs_reload {
            return Err("Repaired service could not be verified; no start".into());
        }
    }
    if action == "status" {
        return Ok(service.status(registered, None));
    }
    let file = p.file.as_ref().ok_or("File required")?;
    if action == "disable" {
        if registered {
            require(linux_command(
                execute,
                &["--user", "disable", "--now", &p.name],
            )?)?;
            let s = linux_inspect(p, execute)?;
            if !s.stopped() || s.enabled || !s.matches || matches(p)? != Some(true) {
                return Err("Startup state changed; no file removal".into());
            }
            fs::remove_file(file)?;
            require(linux_command(execute, &["--user", "daemon-reload"])?)?;
        }
        return Ok(Status {
            configured: false,
            matches: false,
            state: "removed".into(),
            enabled: Some(false),
            diagnostic: None,
        });
    }
    if action == "enable" && !registered {
        ensure_dir(p, true)?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(file)?
            .write_all(p.content.as_deref().ok_or("Content required")?.as_bytes())?;
    }
    if matches(p)? != Some(true) {
        return Err("Matching BranchMint startup file required; no start".into());
    }
    // Reload only after explicit local consent. Verify that systemd actually
    // loaded our exact file with no drop-in overriding its executable.
    if !service.loaded || service.needs_reload || action == "enable" {
        require(linux_command(execute, &["--user", "daemon-reload"])?)?;
        service = linux_inspect(p, execute)?;
    }
    if !service.loaded || !service.matches || service.needs_reload || matches(p)? != Some(true) {
        return Err("Service definition could not be verified; no start".into());
    }
    let args = match action {
        "enable" => vec!["--user", "enable", "--now", &p.name],
        "start" if service.stopped() => vec!["--user", "start", &p.name],
        "restart" if service.running() || service.state == "active_not_running" => {
            vec!["--user", "restart", &p.name]
        }
        _ => return Err("Service state changed; check status and review again".into()),
    };
    let success = linux_command(execute, &args)?.success;
    let service = linux_inspect(p, execute)?;
    if !service.matches || matches(p)? != Some(true) {
        return Err("Service status changed; check status before retrying".into());
    }
    let failed = !success || (action == "enable" && !service.enabled);
    let diagnostic = if failed && service.diagnostic.is_none() {
        Some("operation_failed")
    } else {
        None
    };
    Ok(service.status(true, diagnostic))
}

fn unix_manage(p: &Plan, action: &str, execute: &Executor<'_>) -> Result<Status> {
    let matched = matches(p)?;
    if matched == Some(false) {
        return Err("Existing startup file conflicts; no change".into());
    }
    let (active, enabled) = inspect(p, execute)?;
    if matched.is_none() && (active || enabled) {
        return Err("Orphaned startup service; no change".into());
    }
    if action == "status" {
        return Ok(Status {
            configured: matched == Some(true),
            matches: matched == Some(true),
            state: if active { "active" } else { "inactive" }.into(),
            enabled: Some(enabled),
            diagnostic: None,
        });
    }
    let file = p.file.as_ref().ok_or("File required")?;
    if action == "enable" {
        ensure_dir(p, true)?;
        if matched.is_none() {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(file)?
                .write_all(p.content.as_deref().ok_or("Content required")?.as_bytes())?;
        }
        if matches(p)? != Some(true) {
            return Err("Startup file readback failed".into());
        }
        if p.platform == "macos" {
            if !active {
                require(execute(
                    Path::new("/bin/launchctl"),
                    &[
                        "bootstrap",
                        &format!("gui/{}", p.uid.ok_or("UID required")?),
                        text(file)?,
                    ],
                    None,
                )?)?;
            }
        } else {
            require(execute(
                Path::new("/usr/bin/systemctl"),
                &["--user", "daemon-reload"],
                None,
            )?)?;
            require(execute(
                Path::new("/usr/bin/systemctl"),
                &["--user", "enable", "--now", &p.name],
                None,
            )?)?;
        }
        let (a, e) = inspect(p, execute)?;
        if !a || !e {
            return Err("User startup not verified; inspect status".into());
        }
        return Ok(Status {
            configured: true,
            matches: true,
            state: "active".into(),
            enabled: Some(true),
            diagnostic: None,
        });
    }
    if matched == Some(true) {
        if p.platform == "macos" {
            if active {
                require(execute(
                    Path::new("/bin/launchctl"),
                    &[
                        "bootout",
                        &format!("gui/{}/{}", p.uid.ok_or("UID required")?, p.name),
                    ],
                    None,
                )?)?;
            }
        } else {
            require(execute(
                Path::new("/usr/bin/systemctl"),
                &["--user", "disable", "--now", &p.name],
                None,
            )?)?;
        }
        let (a, e) = inspect(p, execute)?;
        if a || e || matches(p)? != Some(true) {
            return Err("Startup state changed; no file removal".into());
        }
        fs::remove_file(file)?;
        if p.platform == "linux" {
            require(execute(
                Path::new("/usr/bin/systemctl"),
                &["--user", "daemon-reload"],
                None,
            )?)?;
        }
    }
    Ok(Status {
        configured: false,
        matches: false,
        state: "removed".into(),
        enabled: Some(false),
        diagnostic: None,
    })
}
pub fn manage(p: &Plan, action: &str, confirmation: &str) -> Result<Status> {
    manage_with(p, action, confirmation, &run)
}
fn manage_with(
    p: &Plan,
    action: &str,
    confirmation: &str,
    execute: &Executor<'_>,
) -> Result<Status> {
    if !matches!(
        action,
        "status" | "enable" | "disable" | "start" | "restart"
    ) || (matches!(action, "start" | "restart") && p.platform != "linux")
    {
        return Err("Invalid startup action".into());
    }
    if action != "status" && confirmation != format!("{} BRANCHMINT STARTUP", action.to_uppercase())
    {
        return Err("Startup confirmation mismatch".into());
    }
    if p.platform == "linux" {
        return linux_manage(p, action, execute);
    }
    if p.platform != "windows" {
        return unix_manage(p, action, execute);
    }
    let task = encoded(include_str!("startup-task.ps1"));
    let input = serde_json::to_string(&serde_json::json!({"action":action,"plan":p}))?;
    let r = execute(
        p.execute
            .as_deref()
            .ok_or("PowerShell executable required")?,
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &task,
        ],
        Some(&input),
    )?;
    if !r.success {
        return Err("Windows user startup operation failed or conflict; inspect status. No elevation requested.".into());
    }
    let s: Status = serde_json::from_str(&r.stdout)?;
    if action == "enable" && (!s.configured || !s.matches) || action == "disable" && s.configured {
        return Err("Startup result not verified".into());
    }
    Ok(s)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotes_and_confirmation() {
        assert_eq!(win("C:\\a b\\").unwrap(), "\"C:\\a b\\\\\"");
        assert!(win("C:\\bad\"path").is_err());
        assert_eq!(xml("a<&\"'"), "a&lt;&amp;&quot;&apos;");
        assert_eq!(unit("a%$ b"), "\"a%%$$ b\"");
        let executable = std::env::current_exe().unwrap();
        let root = executable.parent().unwrap().to_path_buf();
        let p = build(
            "linux",
            executable.clone(),
            root.clone(),
            Some(root.clone()),
            Some(1001),
            None,
        )
        .unwrap();
        assert!(p.content.as_ref().unwrap().contains("worker-watch"));
        assert!(p.content.as_ref().unwrap().contains("NoNewPrivileges=true"));
        assert!(manage(&p, "enable", "wrong").is_err());
        let mac = build(
            "macos",
            executable,
            root.clone(),
            Some(root),
            Some(1001),
            None,
        )
        .unwrap();
        assert!(mac.content.unwrap().contains("ProgramArguments"));
    }

    #[test]
    fn startup_enable_disable_and_conflict_use_only_mock_service() {
        use std::cell::Cell;
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let executable = root.join("branchmint-native.exe");
        fs::write(&executable, b"synthetic fixture").unwrap();
        let state = root.join("state");
        fs::create_dir(&state).unwrap();
        for platform in ["linux", "macos"] {
            let p = build(
                platform,
                executable.clone(),
                state.clone(),
                Some(root.clone()),
                Some(1001),
                None,
            )
            .unwrap();
            let active = Cell::new(false);
            let calls = Cell::new(0);
            let mock = |_: &Path, args: &[&str], _: Option<&str>| {
                calls.set(calls.get() + 1);
                let mut result = Output {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                };
                if platform == "linux" {
                    match args[1] {
                        "show" => {
                            let file = p.file.as_ref().unwrap();
                            result.stdout = format!(
                                "LoadState={}\nActiveState={}\nSubState={}\nUnitFileState={}\nResult=success\nExecMainStatus=0\nFragmentPath={}\nDropInPaths=\nNeedDaemonReload=no\n",
                                if file.exists() { "loaded" } else { "not-found" },
                                if active.get() { "active" } else { "inactive" },
                                if active.get() { "running" } else { "dead" },
                                if active.get() { "enabled" } else { "disabled" },
                                if file.exists() {
                                    file.to_str().unwrap()
                                } else {
                                    ""
                                }
                            );
                        }
                        "enable" => active.set(true),
                        "disable" => active.set(false),
                        "daemon-reload" => {}
                        _ => return Err("Unexpected synthetic command".into()),
                    }
                } else {
                    match args[0] {
                        "print" => {
                            result.success = active.get();
                            if !active.get() {
                                result.stderr = "Could not find service".into();
                            }
                        }
                        "bootstrap" => active.set(true),
                        "bootout" => active.set(false),
                        _ => return Err("Unexpected synthetic command".into()),
                    }
                }
                Ok(result)
            };
            assert!(manage_with(&p, "enable", "wrong", &mock).is_err());
            assert_eq!(calls.get(), 0);
            assert!(!manage_with(&p, "status", "", &mock).unwrap().configured);
            let enabled = manage_with(&p, "enable", "ENABLE BRANCHMINT STARTUP", &mock).unwrap();
            assert!(enabled.configured && enabled.matches && active.get());
            let file = p.file.as_ref().unwrap();
            assert_eq!(
                fs::read_to_string(file).unwrap(),
                p.content.as_deref().unwrap()
            );
            fs::write(file, "conflicting service").unwrap();
            let before = calls.get();
            assert!(manage_with(&p, "disable", "DISABLE BRANCHMINT STARTUP", &mock).is_err());
            assert_eq!(calls.get(), before);
            assert_eq!(fs::read_to_string(file).unwrap(), "conflicting service");
            fs::write(file, p.content.as_deref().unwrap()).unwrap();
            let disabled = manage_with(&p, "disable", "DISABLE BRANCHMINT STARTUP", &mock).unwrap();
            assert!(!disabled.configured && !active.get() && !file.exists());
        }
        let p = build("windows", executable, state, None, None, Some(root)).unwrap();
        let checked = Cell::new(false);
        let mock = |_: &Path, args: &[&str], input: Option<&str>| {
            assert!(args.contains(&"-EncodedCommand"));
            let v: serde_json::Value = serde_json::from_str(input.unwrap()).unwrap();
            assert_eq!(v["action"], "enable");
            assert_eq!(v["plan"]["name"], p.name);
            checked.set(true);
            Ok(Output {
                success: true,
                stdout: r#"{"configured":true,"matches":true,"state":"Start requested"}"#.into(),
                stderr: String::new(),
            })
        };
        assert!(
            manage_with(&p, "enable", "ENABLE BRANCHMINT STARTUP", &mock)
                .unwrap()
                .configured
        );
        assert!(checked.get());
    }
    #[test]
    fn linux_status_distinguishes_registration_enablement_and_recovery() {
        use std::cell::{Cell, RefCell};
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let exe = root.join("branchmint-native");
        fs::write(&exe, b"fixture").unwrap();
        let p = build("linux", exe, root.clone(), Some(root), Some(1001), None).unwrap();
        ensure_dir(&p, true).unwrap();
        let file = p.file.as_ref().unwrap();
        fs::write(file, p.content.as_deref().unwrap()).unwrap();
        let active = Cell::new("inactive");
        let enabled = Cell::new("enabled");
        let result = Cell::new("success");
        let conflict = Cell::new(false);
        let unavailable = Cell::new(false);
        let commands = RefCell::new(Vec::new());
        let mock = |command: &Path, args: &[&str], _: Option<&str>| {
            assert_eq!(command, Path::new("/usr/bin/systemctl"));
            assert_eq!(args[0], "--user");
            commands.borrow_mut().push(args[1].to_string());
            let mut out = Output {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            };
            match args[1] {
                "show" => {
                    if unavailable.get() {
                        out.success = false;
                        out.stderr = "Private bus failure details".into();
                    } else {
                        out.stdout = format!(
                            "LoadState=loaded\nActiveState={}\nSubState={}\nUnitFileState={}\nResult={}\nExecMainStatus=1\nFragmentPath={}\nDropInPaths={}\nNeedDaemonReload=no\n",
                            active.get(),
                            if active.get() == "active" {
                                "running"
                            } else {
                                "dead"
                            },
                            enabled.get(),
                            result.get(),
                            file.to_str().unwrap(),
                            if conflict.get() {
                                "/private/override.conf"
                            } else {
                                ""
                            }
                        );
                    }
                }
                "start" | "restart" => active.set("active"),
                _ => panic!("Unexpected service mutation"),
            }
            Ok(out)
        };
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert!(status.configured && status.matches && status.enabled == Some(true));
        assert_eq!(status.state, "inactive");
        assert_eq!(status.diagnostic.as_deref(), Some("enabled_not_running"));
        active.set("failed");
        result.set("exit-code");
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert_eq!(status.state, "failed");
        assert_eq!(status.diagnostic.as_deref(), Some("worker_exit"));
        assert!(manage_with(&p, "start", "wrong", &mock).is_err());
        assert!(!commands.borrow().iter().any(|x| x == "start"));
        let status = manage_with(&p, "start", "START BRANCHMINT STARTUP", &mock).unwrap();
        assert_eq!(status.state, "running");
        let status = manage_with(&p, "restart", "RESTART BRANCHMINT STARTUP", &mock).unwrap();
        assert_eq!(status.state, "running");
        enabled.set("disabled");
        active.set("inactive");
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert!(status.configured && status.enabled == Some(false));
        assert_eq!(status.diagnostic.as_deref(), Some("not_enabled"));
        conflict.set(true);
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert!(!status.matches);
        let before = commands.borrow().iter().filter(|x| *x == "start").count();
        assert!(manage_with(&p, "start", "START BRANCHMINT STARTUP", &mock).is_err());
        assert_eq!(
            commands.borrow().iter().filter(|x| *x == "start").count(),
            before
        );
        conflict.set(false);
        unavailable.set(true);
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert_eq!(status.state, "unavailable");
        assert_eq!(
            status.diagnostic.as_deref(),
            Some("service_status_unavailable")
        );
        assert!(
            !serde_json::to_string(&status)
                .unwrap()
                .contains("Private bus failure")
        );
    }

    #[test]
    fn linux_legacy_bad_setting_repairs_only_exact_unit_after_consent() {
        use std::cell::Cell;
        assert_eq!(
            unit_directory("/home/example/space % dollar$").unwrap(),
            "/home/example/space %% dollar$"
        );
        assert!(unit_directory("/home/example/trailing ").is_err());
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let exe = root.join("branchmint-native");
        fs::write(&exe, b"fixture").unwrap();
        let p = build("linux", exe, root.clone(), Some(root), Some(1001), None).unwrap();
        ensure_dir(&p, true).unwrap();
        let file = p.file.as_ref().unwrap();
        let content = p.content.as_ref().unwrap();
        let working = text(&p.working_dir).unwrap();
        let legacy = content.replacen(
            format!("WorkingDirectory={}\n", unit_directory(working).unwrap()).as_str(),
            &format!("WorkingDirectory={}\n", unit(working)),
            1,
        );
        assert_ne!(&legacy, content);
        fs::write(file, &legacy).unwrap();
        let reload = Cell::new(false);
        let active = Cell::new(false);
        let override_present = Cell::new(false);
        let mock = |_: &Path, args: &[&str], _: Option<&str>| {
            let mut out = Output {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            };
            match args[1] {
                "show" => {
                    out.stdout = format!(
                        "LoadState={}\nActiveState={}\nSubState={}\nUnitFileState=enabled\nResult=success\nExecMainStatus=0\nFragmentPath={}\nDropInPaths={}\nNeedDaemonReload=no\n",
                        if reload.get() {
                            "loaded"
                        } else {
                            "bad-setting"
                        },
                        if active.get() { "active" } else { "inactive" },
                        if active.get() { "running" } else { "dead" },
                        file.display(),
                        if override_present.get() {
                            "/foreign/override.conf"
                        } else {
                            ""
                        }
                    )
                }
                "daemon-reload" => {
                    assert_eq!(fs::read_to_string(file).unwrap(), *content);
                    reload.set(true);
                }
                "start" => {
                    assert!(reload.get());
                    active.set(true);
                }
                _ => panic!("Unexpected mutation"),
            }
            Ok(out)
        };
        let status = manage_with(&p, "status", "", &mock).unwrap();
        assert_eq!(
            status.diagnostic.as_deref(),
            Some("startup_repair_required")
        );
        assert_eq!(fs::read_to_string(file).unwrap(), legacy);
        assert!(manage_with(&p, "start", "wrong", &mock).is_err());
        override_present.set(true);
        assert!(manage_with(&p, "start", "START BRANCHMINT STARTUP", &mock).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), legacy);
        override_present.set(false);
        fs::write(file, legacy.clone() + "# foreign edit\n").unwrap();
        assert!(manage_with(&p, "start", "START BRANCHMINT STARTUP", &mock).is_err());
        assert!(!reload.get());
        fs::write(file, &legacy).unwrap();
        assert_eq!(
            manage_with(&p, "start", "START BRANCHMINT STARTUP", &mock)
                .unwrap()
                .state,
            "running"
        );
        assert_eq!(fs::read_to_string(file).unwrap(), *content);
    }
}
