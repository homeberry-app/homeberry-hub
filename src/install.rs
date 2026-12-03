use homeberry_hub::{Result, private_directory};
use std::{
    env, fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub struct InstallOptions {
    pub system: bool,
    pub prefix: Option<PathBuf>,
    pub no_service: bool,
    pub open_dashboard: bool,
}

impl InstallOptions {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut system = false;
        let mut prefix = None;
        let mut no_service = false;
        let mut open_dashboard = false;
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--system" => system = true,
                "--no-service" => no_service = true,
                "--open" => open_dashboard = true,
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
            open_dashboard,
        })
    }
}

pub fn default_data_dir() -> Result<PathBuf> {
    let opts = InstallOptions {
        system: false,
        prefix: None,
        no_service: true,
        open_dashboard: false,
    };
    Ok(resolved_prefix(&opts)?.join("data"))
}

pub fn run_install(args: &[String]) -> Result<()> {
    let opts = InstallOptions::parse(args)?;
    let source_exe = env::current_exe()?;
    install_from_binary(&source_exe, &opts)
}

pub fn install_from_binary(source_exe: &Path, opts: &InstallOptions) -> Result<()> {
    if opts.system {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        return Err("--system is only supported on Linux and Windows".into());

        #[cfg(target_os = "linux")]
        if unsafe { libc_geteuid() } != 0 {
            return Err("--system requires root (run with sudo)".into());
        }
    }

    let prefix = resolved_prefix(opts)?;
    let data_dir = prefix.join("data");
    fs::create_dir_all(&prefix)?;
    private_directory(&data_dir)?;

    let bin_name = if cfg!(target_os = "windows") {
        "homeberry-hub.exe"
    } else {
        "homeberry-hub"
    };
    let compat_name = if cfg!(target_os = "windows") {
        "prism-hub.exe"
    } else {
        "prism-hub"
    };

    let installed_bin = prefix.join(bin_name);
    let compat_bin = prefix.join(compat_name);
    stage_executable(source_exe, &installed_bin)?;
    stage_executable(source_exe, &compat_bin)?;

    if !opts.no_service {
        if cfg!(target_os = "macos") {
            install_launchd(&installed_bin, &data_dir, &prefix)?;
        } else if cfg!(target_os = "linux") {
            install_systemd(&installed_bin, &data_dir, opts.system)?;
        } else if cfg!(target_os = "windows") {
            install_windows_task(&installed_bin, &data_dir, opts.system)?;
        }
    }

    println!(
        "Installed {} v{} at {}",
        homeberry_hub::brand::HUB_NAME,
        env!("CARGO_PKG_VERSION"),
        prefix.display()
    );
    println!("Open Homeberry -> Settings -> Homeberry Hub on your home Wi-Fi to finish setup.");
    println!("Local dashboard (PWA): http://127.0.0.1:8787/");
    if let Some(ip) = detect_lan_ipv4() {
        println!("LAN dashboard (HTTPS): https://{ip}:8789/ (after setting a dashboard password)");
    }

    if opts.open_dashboard && !opts.no_service {
        let _ = open_browser("http://127.0.0.1:8787/");
    }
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
    } else if cfg!(target_os = "windows") {
        let _ = Command::new("schtasks")
            .args(["/End", "/TN", "HomeberryHub"])
            .status();
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", "HomeberryHub", "/F"])
            .status();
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
        "{} v{}",
        homeberry_hub::brand::HUB_NAME,
        env!("CARGO_PKG_VERSION")
    );
    println!("Install directory: {}", prefix.display());
    println!("Data directory:    {}", prefix.join("data").display());
    println!("Local dashboard:   http://127.0.0.1:8787/");
    if let Some(ip) = detect_lan_ipv4() {
        println!("LAN HTTPS URL:     https://{ip}:8789/");
    }
    println!("Service:           {}", detect_service_status(opts.system));
    Ok(())
}

pub fn run_info(args: &[String]) -> Result<()> {
    let opts = InstallOptions::parse(args)?;
    let prefix = resolved_prefix(&opts)?;
    let data_dir = prefix.join("data");

    println!(
        "{} v{} ({})",
        homeberry_hub::brand::HUB_NAME,
        env!("CARGO_PKG_VERSION"),
        crate::updater::current_target()
    );
    println!("Service:           {}", detect_service_status(opts.system));
    println!("Install directory: {}", prefix.display());
    println!("Data directory:    {}", data_dir.display());
    println!("Local dashboard:   http://127.0.0.1:8787/");

    if let Some(ip) = detect_lan_ipv4() {
        println!("LAN HTTPS URL:     https://{ip}:8789/");
    }

    let tls_path = data_dir.join("tls-identity.json");
    if let Ok(bytes) = fs::read(&tls_path)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
    {
        if let Some(hostname) = val.get("hostname").and_then(|v| v.as_str()) {
            println!("mDNS hostname:     https://{hostname}:8789/");
        }
        if let Some(fp) = val.get("fingerprint").and_then(|v| v.as_str()) {
            println!("TLS fingerprint:   {fp}");
        }
    }

    Ok(())
}

pub fn run_open() -> Result<()> {
    open_browser("http://127.0.0.1:8787/")
}

pub fn detect_lan_ipv4() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified() {
        Some(ip.to_string())
    } else {
        None
    }
}

fn open_browser(url: &str) -> Result<()> {
    let status = if cfg!(target_os = "macos") {
        Command::new("open").arg(url).status()?
    } else if cfg!(target_os = "windows") {
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .status()?
    } else {
        Command::new("xdg-open").arg(url).status()?
    };
    if !status.success() {
        return Err(format!("could not open {url} in the default browser").into());
    }
    Ok(())
}

fn detect_service_status(system: bool) -> String {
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

fn resolved_prefix(opts: &InstallOptions) -> Result<PathBuf> {
    if let Some(p) = &opts.prefix {
        return Ok(p.clone());
    }
    if cfg!(target_os = "windows") {
        if opts.system {
            let base = env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
            return Ok(PathBuf::from(base).join("HomeberryHub"));
        }
        let base = env::var("LOCALAPPDATA")
            .or_else(|_| env::var("USERPROFILE").map(|p| format!(r"{p}\AppData\Local")))
            .map_err(|_| "LOCALAPPDATA environment variable not set")?;
        return Ok(PathBuf::from(base).join("HomeberryHub"));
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

fn render_windows_task_command(binary: &Path, data_dir: &Path) -> String {
    format!(
        "\"{}\" serve-household \"{}\" 127.0.0.1:8787",
        binary.display(),
        data_dir.display()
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

fn install_windows_task(binary: &Path, data_dir: &Path, system: bool) -> Result<()> {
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
    fn renders_valid_launchd_systemd_and_windows_units() {
        let bin = Path::new("/opt/prism-hub/homeberry-hub");
        let data = Path::new("/opt/prism-hub/data");
        let plist = render_launchd_plist(bin, data, Path::new("/opt/prism-hub"));
        assert!(plist.contains("net.prismworkspace.hub"));
        assert!(plist.contains("serve-household"));
        assert!(plist.contains("/opt/prism-hub/homeberry-hub"));

        let unit = render_systemd_unit(bin, data, true);
        assert!(unit.contains("User=prism-hub"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("Homeberry Hub encrypted household service"));

        let win_cmd = render_windows_task_command(
            Path::new(r"C:\ProgramData\HomeberryHub\homeberry-hub.exe"),
            Path::new(r"C:\ProgramData\HomeberryHub\data"),
        );
        assert!(win_cmd.contains("serve-household"));
        assert!(win_cmd.contains("127.0.0.1:8787"));
    }

    #[test]
    fn parses_open_flag() {
        let args = vec!["--no-service".to_owned(), "--open".to_owned()];
        let opts = InstallOptions::parse(&args).unwrap();
        assert!(opts.no_service);
        assert!(opts.open_dashboard);
        assert!(!opts.system);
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
            open_dashboard: false,
        };
        install_from_binary(&dummy_src, &opts).unwrap();
        let expected_bin = if cfg!(target_os = "windows") {
            "homeberry-hub.exe"
        } else {
            "homeberry-hub"
        };
        let expected_compat = if cfg!(target_os = "windows") {
            "prism-hub.exe"
        } else {
            "prism-hub"
        };
        assert!(prefix.join(expected_bin).exists());
        assert!(prefix.join(expected_compat).exists());
        assert!(prefix.join("data").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }
}
