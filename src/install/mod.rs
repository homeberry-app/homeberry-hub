mod service;
#[cfg(test)]
mod tests;

use homeberry_hub::{Result, private_directory};
use std::{
    env, fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use service::{
    detect_service_status, install_launchd, install_systemd, install_windows_task,
    uninstall_service,
};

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

    uninstall_service(opts.system)?;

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

#[cfg(target_os = "linux")]
unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}
