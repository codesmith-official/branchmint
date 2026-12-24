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
                    unit(working)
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
    let a = execute(
        Path::new("/usr/bin/systemctl"),
        &["--user", "is-active", &p.name],
        None,
    )?;
    let e = execute(
        Path::new("/usr/bin/systemctl"),
        &["--user", "is-enabled", &p.name],
        None,
    )?;
    let active = a.stdout.trim();
    let enabled = e.stdout.trim();
    let missing = enabled.is_empty()
        && e.stderr.to_lowercase().contains("does not exist")
        && !e.stderr.to_lowercase().contains("failed to connect");
    if !matches!(
        active,
        "active" | "inactive" | "failed" | "unknown" | "activating" | "deactivating"
    ) || (!missing && !matches!(enabled, "enabled" | "disabled" | "not-found" | "static"))
    {
        return Err("systemd user service status unavailable".into());
    }
    Ok((
        matches!(active, "active" | "activating" | "deactivating"),
        enabled == "enabled",
    ))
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
    if !matches!(action, "status" | "enable" | "disable") {
        return Err("Invalid startup action".into());
    }
    if action != "status" && confirmation != format!("{} BRANCHMINT STARTUP", action.to_uppercase())
    {
        return Err("Startup confirmation mismatch".into());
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
                        "is-active" => {
                            result.stdout = if active.get() { "active" } else { "inactive" }.into();
                        }
                        "is-enabled" => {
                            result.stdout =
                                if active.get() { "enabled" } else { "disabled" }.into();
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
}
