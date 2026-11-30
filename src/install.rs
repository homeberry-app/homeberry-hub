use homeberry_hub::{Result, private_directory};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub struct InstallOptions {
    pub system: bool,
    pub prefix: Option<PathBuf>,
    pub no_service: bool,
}

impl InstallOptions {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut system = false;
        let mut prefix = None;
        let mut no_service = false;
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--system" => system = true,
                "--no-service" => no_service = true,
                "--prefix" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing path after --prefix")?;
                    prefix = Some(PathBuf::from(value));
                }
                flag => return Err(format!("unknown install option: {flag}").into()),
            }
            idx += 1;
        }
        Ok(Self {
            system,
            prefix,
            no_service,
        })
    }
}

pub fn run_install(args: &[String]) -> Result<()> {
    let opts = InstallOptions::parse(args)?;
    let source_exe = env::current_exe()?;
    install_from_binary(&source_exe, &opts)
}

pub fn install_from_binary(source_exe: &Path, opts: &InstallOptions) -> Result<()> {
    if opts.system {
        #[cfg(not(target_os = "linux"))]
        return Err("--system is only supported on Linux".into());

        #[cfg(target_os = "linux")]
        if unsafe { libc_geteuid() } != 0 {
            return Err("--system requires root (run with sudo)".into());
        }
    }

    let prefix = resolved_prefix(opts)?;
    let data_dir = prefix.join("data");
    fs::create_dir_all(&prefix)?;
    private_directory(&data_dir)?;

    let installed_bin = prefix.join("homeberry-hub");
    let compat_bin = prefix.join("prism-hub");
    stage_executable(source_exe, &installed_bin)?;
    stage_executable(source_exe, &compat_bin)?;

    if !opts.no_service {
        if cfg!(target_os = "macos") {
            install_launchd(&installed_bin, &data_dir, &prefix)?;
        } else if cfg!(target_os = "linux") {
            install_systemd(&installed_bin, &data_dir, opts.system)?;
        }
    }

    println!(
        "Installed {} at {}",
        homeberry_hub::brand::HUB_NAME,
        prefix.display()
    );
    println!("Open Homeberry -> Settings -> Homeberry Hub on your home Wi-Fi to finish setup.");
    println!("Local admin dashboard: http://127.0.0.1:8787/");
    Ok(())
}

pub fn run_uninstall(args: &[String]) -> Result<()> {
    let opts = InstallOptions::parse(args)?;
    let prefix = resolved_prefix(&opts)?;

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
        if opts.system {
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
    }

    println!(
        "Stopped and removed {} service.",
        homeberry_hub::brand::HUB_NAME
    );
    println!(
        "Your encrypted data directory was preserved at: {}",
        prefix.join("data").display()
    );
    Ok(())
}

pub fn run_status(args: &[String]) -> Result<()> {
    let opts = InstallOptions::parse(args)?;
    let prefix = resolved_prefix(&opts)?;
    println!(
        "{} directory: {}",
        homeberry_hub::brand::HUB_NAME,
        prefix.display()
    );
    println!("Data directory: {}", prefix.join("data").display());
    println!("Local admin dashboard: http://127.0.0.1:8787/");

    if cfg!(target_os = "macos") {
        let uid = current_uid_string();
        let status = Command::new("launchctl")
            .args(["print", &format!("gui/{uid}/net.prismworkspace.hub")])
            .output();
        match status {
            Ok(out) if out.status.success() => println!("Service: running (launchd)"),
            _ => println!("Service: not running"),
        }
    } else if cfg!(target_os = "linux") {
        let mut cmd = Command::new("systemctl");
        if !opts.system {
            cmd.arg("--user");
        }
        cmd.args(["is-active", "prism-hub.service"]);
        match cmd.output() {
            Ok(out) => {
                let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                println!(
                    "Service: {} (systemd)",
                    if state.is_empty() { "inactive" } else { &state }
                );
            }
            Err(_) => println!("Service: unknown (systemctl unavailable)"),
        }
    }
    Ok(())
}

fn resolved_prefix(opts: &InstallOptions) -> Result<PathBuf> {
    if let Some(p) = &opts.prefix {
        return Ok(p.clone());
    }
    if opts.system {
        return Ok(PathBuf::from("/opt/prism-hub"));
    }
    let home = PathBuf::from(env::var("HOME").map_err(|_| "HOME environment variable not set")?);
    if cfg!(target_os = "macos") {
        Ok(home.join("Library/Application Support/PrismHub"))
    } else {
        Ok(home.join(".local/share/prism-hub"))
    }
}

fn stage_executable(source: &Path, dest: &Path) -> Result<()> {
    if source == dest {
        return Ok(());
    }
    let tmp = dest.with_extension("tmp");
    fs::copy(source, &tmp)?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp, dest)?;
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

fn render_launchd_plist(binary: &Path, data_dir: &Path, log_dir: &Path) -> String {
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

fn render_systemd_unit(binary: &Path, data_dir: &Path, system: bool) -> String {
    let user_line = if system { "User=prism-hub\n" } else { "" };
    let wanted_by = if system {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\nDescription={} encrypted household service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n{user_line}ExecStart=\"{}\" serve-household \"{}\" 127.0.0.1:8787\nRestart=on-failure\nRestartSec=3\nUMask=0077\n\n[Install]\nWantedBy={wanted_by}\n",
        homeberry_hub::brand::HUB_NAME,
        binary.display(),
        data_dir.display(),
    )
}

fn install_launchd(binary: &Path, data_dir: &Path, log_dir: &Path) -> Result<()> {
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

fn install_systemd(binary: &Path, data_dir: &Path, system: bool) -> Result<()> {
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

#[cfg(target_os = "linux")]
unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_launchd_and_systemd_units() {
        let bin = Path::new("/opt/prism-hub/homeberry-hub");
        let data = Path::new("/opt/prism-hub/data");
        let plist = render_launchd_plist(bin, data, Path::new("/opt/prism-hub"));
        assert!(plist.contains("net.prismworkspace.hub"));
        assert!(plist.contains("serve-household"));
        assert!(plist.contains("/opt/prism-hub/homeberry-hub"));

        let unit = render_systemd_unit(bin, data, true);
        assert!(unit.contains("User=prism-hub"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("Homeberry Hub encrypted household service"));
    }

    #[test]
    fn no_service_install_stages_binary_and_private_data_dir() {
        let dir = env::temp_dir().join(format!("homeberry-install-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let dummy_src = dir.join("src-bin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&dummy_src, b"#!/bin/sh\necho ok\n").unwrap();

        let prefix = dir.join("installed");
        let opts = InstallOptions {
            system: false,
            prefix: Some(prefix.clone()),
            no_service: true,
        };
        install_from_binary(&dummy_src, &opts).unwrap();
        assert!(prefix.join("homeberry-hub").exists());
        assert!(prefix.join("prism-hub").exists());
        assert!(prefix.join("data").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }
}
