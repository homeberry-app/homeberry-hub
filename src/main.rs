mod ai_addon;
mod ai_models;
mod cloud;
mod cloud_control;
mod cloud_oauth;
mod enrollment;
mod events;
mod gateway;
mod install;
mod local_server;
mod relay_connector;
mod remote_access;
mod updater;

use homeberry_hub::{Result, Store};
use std::{env, net::SocketAddr, path::Path};
use tiny_http::Server;

fn serve_household_loop(directory: &Path, address: SocketAddr, enable_gateway: bool) -> Result<()> {
    if !address.ip().is_loopback() {
        return Err(
            "local admin listener only binds to loopback; LAN uses authenticated TLS on port 8789"
                .into(),
        );
    }
    let mut store = Store::open(directory)?;
    let events = events::EventLog::default();
    events.record(
        "info",
        "startup",
        format!("Admin listener starting on {address}"),
    );
    let tls_bind = env::var("HOMEBERRY_HUB_TLS_BIND")
        .or_else(|_| env::var("PRISM_HUB_TLS_BIND"))
        .unwrap_or_else(|_| "0.0.0.0:8789".into());
    let gateway = if enable_gateway {
        match gateway::start(directory, &tls_bind, events.clone()) {
            Ok(value) => Some(value),
            Err(error) => {
                events.record(
                    "error",
                    "gateway",
                    "Secure TLS listener unavailable at startup",
                );
                eprintln!("Secure listener unavailable: {error}");
                None
            }
        }
    } else {
        None
    };
    let server = Server::http(address)?;
    println!(
        "{} v{} listening on http://{}/",
        homeberry_hub::brand::HUB_NAME,
        env!("CARGO_PKG_VERSION"),
        server.server_addr()
    );
    if let Some(ip) = install::detect_lan_ipv4() {
        println!("LAN HTTPS gateway & PWA: https://{ip}:8789/");
    }
    let port = server
        .server_addr()
        .to_ip()
        .ok_or("missing listener address")?
        .port();
    for request in server.incoming_requests() {
        // Never log URLs, headers, credentials, archive contents, or client errors.
        if local_server::handle(
            request,
            &mut store,
            directory,
            port,
            gateway.as_ref(),
            &events,
        )
        .is_err()
        {
            events.record("error", "admin", "Admin request failed; no receipt issued");
            eprintln!("Hub request failed; no receipt issued.");
        }
    }
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.is_empty() && env::var_os("HOMEBERRY_CLOUD_MODE").is_some() {
        return cloud::run_serve_cloud();
    }
    match args.as_slice() {
        [command] if command == "serve-cloud" => {
            cloud::run_serve_cloud()?;
        }
        [] => {
            let data_dir = install::default_data_dir()?;
            serve_household_loop(&data_dir, "127.0.0.1:8787".parse()?, true)?;
        }
        [command] if command == "start" => {
            let data_dir = install::default_data_dir()?;
            serve_household_loop(&data_dir, "127.0.0.1:8787".parse()?, true)?;
        }
        [command] if command == "open" => {
            install::run_open()?;
        }
        [command, rest @ ..] if command == "info" => {
            install::run_info(rest)?;
        }
        [command, rest @ ..] if command == "install" => {
            install::run_install(rest)?;
        }
        [command, rest @ ..] if command == "uninstall" => {
            install::run_uninstall(rest)?;
        }
        [command, rest @ ..] if command == "status" => {
            install::run_status(rest)?;
        }
        [command, rest @ ..] if command == "update" => {
            updater::run_cli(rest)?;
        }
        [command, directory, output] if command == "create-vault" => {
            let id = Store::open(Path::new(directory))?.create_vault(Path::new(output))?;
            println!("Created vault {id}. Credentials saved privately; keep them separate from the recovery key.");
        }
        [command, directory, vault] if command == "revoke-vault" => {
            if !Store::open(Path::new(directory))?.revoke(vault)? { return Err("active vault not found".into()); }
            println!("Vault access revoked. Stored snapshots retained.");
        }
        [command, directory, address] if command == "serve" || command == "serve-household" => {
            let address: SocketAddr = address.parse()?;
            serve_household_loop(Path::new(directory), address, command == "serve-household")?;
        }
        _ => return Err("usage: homeberry-hub [start | open | info [--system] | install [--system] [--prefix DIR] [--no-service] [--open] | uninstall [--system] | status [--system] | update [--check] [--force] [--url URL] | serve-household DATA_DIR 127.0.0.1:8787 | serve DATA_DIR 127.0.0.1:8787 | create-vault DATA_DIR CREDENTIAL_FILE | revoke-vault DATA_DIR VAULT_ID]".into()),
    }
    Ok(())
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Err(error) = run() {
        eprintln!("{}: {error}", homeberry_hub::brand::HUB_NAME);
        std::process::exit(1);
    }
}
