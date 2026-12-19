use super::service::{render_launchd_plist, render_systemd_unit, render_windows_task_command};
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
