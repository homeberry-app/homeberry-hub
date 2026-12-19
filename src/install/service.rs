use homeberry_hub::Result;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn detect_service_status(system: bool) -> String {
    if cfg!(target_os = "macos") {
        let uid = current_uid_string();
        let status = Command::new("launchctl")
            .args(["print", &format!("gui/{uid}/net.prismworkspace.hub")])
            .output();
        match status {
            Ok(out) if out.status.success() => "running (launchd)".to_owned(),
            _ => "not running".to_owned(),
        }
    } else if cfg!(target_os = "linux") {
        let mut cmd = Command::new("systemctl");
        if !system {
            cmd.arg("--user");
        }
        cmd.args(["is-active", "prism-hub.service"]);
        match cmd.output() {
            Ok(out) => {
                let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                format!(
                    "{} (systemd)",
                    if state.is_empty() { "inactive" } else { &state }
                )
            }
            Err(_) => "unknown (systemctl unavailable)".to_owned(),
        }
    } else if cfg!(target_os = "windows") {
        match Command::new("schtasks")
            .args(["/Query", "/TN", "HomeberryHub", "/FO", "LIST"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if text.contains("Running") {
                    "running (Windows Scheduled Task)".to_owned()
                } else {
                    "installed (Windows Scheduled Task)".to_owned()
                }
            }
            _ => "not installed".to_owned(),
        }
    } else {
        "unsupported platform".to_owned()
    }
}

pub(super) fn uninstall_service(system: bool) -> Result<()> {
    if cfg!(target_os = "macos") {
        let plist = macos_launchagent_path()?;
        let uid = current_uid_string();
        let _ = Command::new("launchctl")
            .args(["bootout", &format!("gui/{uid}/net.prismworkspace.hub")])
            .status();
        if plist.exists() {
            fs::remove_file(&plist)?;
        }
    } else if cfg!(target_os = "linux") {
        if system {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", "prism-hub.service"])
                .status();
            let unit = Path::new("/etc/systemd/system/prism-hub.service");
            if unit.exists() {
                fs::remove_file(unit)?;
            }
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        } else {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", "prism-hub.service"])
                .status();
            let unit = linux_user_unit_path()?;
            if unit.exists() {
                fs::remove_file(&unit)?;
            }
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
        }
    } else if cfg!(target_os = "windows") {
        let _ = Command::new("schtasks")
            .args(["/End", "/TN", "HomeberryHub"])
            .status();
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", "HomeberryHub", "/F"])
            .status();
    }
    Ok(())
}

fn macos_launchagent_path() -> Result<PathBuf> {
    let home = PathBuf::from(env::var("HOME").map_err(|_| "HOME not set")?);
    Ok(home.join("Library/LaunchAgents/net.prismworkspace.hub.plist"))
}

fn linux_user_unit_path() -> Result<PathBuf> {
    let home = PathBuf::from(env::var("HOME").map_err(|_| "HOME not set")?);
    Ok(home.join(".config/systemd/user/prism-hub.service"))
}

pub(super) fn render_launchd_plist(binary: &Path, data_dir: &Path, log_dir: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>net.prismworkspace.hub</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>serve-household</string>
        <string>{data}</string>
        <string>127.0.0.1:8787</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
</dict>
</plist>
"#,
        bin = xml_escape(&binary.to_string_lossy()),
        data = xml_escape(&data_dir.to_string_lossy()),
        stdout = xml_escape(&log_dir.join("hub.out.log").to_string_lossy()),
        stderr = xml_escape(&log_dir.join("hub.err.log").to_string_lossy()),
    )
}

pub(super) fn render_systemd_unit(binary: &Path, data_dir: &Path, system: bool) -> String {
    let user_line = if system { "User=prism-hub\n" } else { "" };
    let hardening = if system {
        let prefix_dir = binary
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "/opt/prism-hub".to_owned());
        format!(
            "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nReadWritePaths={} {}\n",
            data_dir.display(),
            prefix_dir
        )
    } else {
        "NoNewPrivileges=yes\n".to_owned()
    };
    let wanted_by = if system {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\nDescription={} encrypted household service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n{user_line}ExecStart=\"{}\" serve-household \"{}\" 127.0.0.1:8787\nRestart=on-failure\nRestartSec=3\nUMask=0077\n{hardening}\n[Install]\nWantedBy={wanted_by}\n",
        homeberry_hub::brand::HUB_NAME,
        binary.display(),
        data_dir.display(),
    )
}

pub(super) fn render_windows_task_command(binary: &Path, data_dir: &Path) -> String {
    format!(
        "\"{}\" serve-household \"{}\" 127.0.0.1:8787",
        binary.display(),
        data_dir.display()
    )
}

pub(super) fn install_launchd(binary: &Path, data_dir: &Path, log_dir: &Path) -> Result<()> {
    let plist_path = macos_launchagent_path()?;
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&plist_path, render_launchd_plist(binary, data_dir, log_dir))?;
    let uid = current_uid_string();
    let domain = format!("gui/{uid}");
    let _ = Command::new("launchctl")
        .args(["bootout", &format!("{domain}/net.prismworkspace.hub")])
        .status();
    let status = Command::new("launchctl")
        .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
        .status()?;
    if !status.success() {
        return Err("launchctl bootstrap failed".into());
    }
    Ok(())
}

pub(super) fn install_systemd(binary: &Path, data_dir: &Path, system: bool) -> Result<()> {
    if system {
        let user_exists = Command::new("id")
            .args(["-u", "prism-hub"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !user_exists {
            let _ = Command::new("useradd")
                .args([
                    "--system",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "prism-hub",
                ])
                .status();
        }
        let _ = Command::new("chown")
            .args(["-R", "prism-hub:prism-hub", &data_dir.to_string_lossy()])
            .status();
        if let Some(prefix) = binary.parent() {
            let _ = Command::new("chown")
                .args(["-R", "prism-hub:prism-hub", &prefix.to_string_lossy()])
                .status();
        }
        let unit_path = Path::new("/etc/systemd/system/prism-hub.service");
        fs::write(unit_path, render_systemd_unit(binary, data_dir, true))?;
        run_checked("systemctl", &["daemon-reload"])?;
        run_checked("systemctl", &["enable", "prism-hub.service"])?;
        run_checked("systemctl", &["restart", "prism-hub.service"])?;
    } else {
        let unit_path = linux_user_unit_path()?;
        if let Some(parent) = unit_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&unit_path, render_systemd_unit(binary, data_dir, false))?;
        run_checked("systemctl", &["--user", "daemon-reload"])?;
        run_checked("systemctl", &["--user", "enable", "prism-hub.service"])?;
        run_checked("systemctl", &["--user", "restart", "prism-hub.service"])?;
    }
    Ok(())
}

pub(super) fn install_windows_task(binary: &Path, data_dir: &Path, system: bool) -> Result<()> {
    let task_cmd = render_windows_task_command(binary, data_dir);
    let schedule = if system { "ONSTART" } else { "ONLOGON" };
    let mut args = vec![
        "/Create",
        "/F",
        "/TN",
        "HomeberryHub",
        "/SC",
        schedule,
        "/TR",
        &task_cmd,
    ];
    if system {
        args.extend(["/RU", "SYSTEM", "/RL", "HIGHEST"]);
    }
    run_checked("schtasks", &args)?;
    let _ = Command::new("schtasks")
        .args(["/Run", "/TN", "HomeberryHub"])
        .status();
    Ok(())
}

fn run_checked(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).status()?;
    if !status.success() {
        return Err(format!("{program} {} failed", args.join(" ")).into());
    }
    Ok(())
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn current_uid_string() -> String {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| "501".to_owned())
}
