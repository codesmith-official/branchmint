//! Explicit native folder picker. Only launched when the human clicks Browse.
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;
pub fn pick() -> Result<Option<PathBuf>> {
    let (command, args): (PathBuf, Vec<String>) = if cfg!(windows) {
        let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("SystemRoot unavailable")?);
        let code = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description='Choose a local Git repository'; $d.ShowNewFolderButton=$false; if($d.ShowDialog() -eq 'OK'){[Console]::Write($d.SelectedPath)}";
        let encoded = STANDARD.encode(
            code.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        (
            root.join("System32/WindowsPowerShell/v1.0/powershell.exe"),
            vec![
                "-NoLogo".into(),
                "-NoProfile".into(),
                "-STA".into(),
                "-EncodedCommand".into(),
                encoded,
            ],
        )
    } else if cfg!(target_os = "macos") {
        (
            PathBuf::from("/usr/bin/osascript"),
            vec![
                "-e".into(),
                "POSIX path of (choose folder with prompt \"Choose a local Git repository\")"
                    .into(),
            ],
        )
    } else if Path::new("/usr/bin/zenity").is_file() {
        (
            PathBuf::from("/usr/bin/zenity"),
            vec![
                "--file-selection".into(),
                "--directory".into(),
                "--title=Choose a local Git repository".into(),
            ],
        )
    } else if Path::new("/usr/bin/kdialog").is_file() {
        (
            PathBuf::from("/usr/bin/kdialog"),
            vec!["--getexistingdirectory".into()],
        )
    } else {
        return Err("Native folder picker unavailable; paste the repository path instead".into());
    };
    if !command.is_absolute() || !command.is_file() {
        return Err("Native folder picker unavailable; paste the repository path instead".into());
    }
    let mut output = tempfile::tempfile()?;
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.spawn()?;
    let Some(status) = child.wait_timeout(Duration::from_secs(120))? else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Folder picker timed out. Paste the path instead.".into());
    };
    if !status.success() {
        return Ok(None);
    }
    output.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    output.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("Folder picker output too large".into());
    }
    let text = String::from_utf8(bytes)?.trim().to_owned();
    if text.is_empty() {
        return Ok(None);
    }
    let path = dunce::canonicalize(PathBuf::from(text))?;
    if !path.is_dir() {
        return Err("Choose an existing directory".into());
    }
    Ok(Some(path))
}
