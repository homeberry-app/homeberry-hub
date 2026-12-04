mod cloud;
mod cloud_control;
mod cloud_oauth;
mod enrollment;
mod events;
mod gateway;
mod install;
mod relay_connector;
mod remote_access;
mod updater;
use homeberry_hub::{HubConfig, MAX_ARCHIVE, Result, Store};
use std::{env, net::SocketAddr, path::Path};
use tiny_http::{Header, Method, Request, Response, Server};

fn reply(request: Request, status: u16, body: Vec<u8>, content_type: &str) {
    reply_with_headers(request, status, body, content_type, &[]);
}

fn reply_with_headers(
    request: Request,
    status: u16,
    body: Vec<u8>,
    content_type: &str,
    extra_headers: &[(&str, &str)],
) {
    let mut response = Response::from_data(body)
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", content_type).unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
        .with_header(Header::from_bytes("X-Content-Type-Options", "nosniff").unwrap())
        .with_header(Header::from_bytes("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'").unwrap())
        .with_header(Header::from_bytes("Referrer-Policy", "no-referrer").unwrap());
    for (name, value) in extra_headers {
        response = response.with_header(Header::from_bytes(*name, *value).unwrap());
    }
    let _ = request.respond(response);
}

fn json(request: Request, status: u16, body: serde_json::Value) {
    reply(
        request,
        status,
        serde_json::to_vec(&body).unwrap(),
        "application/json",
    );
}

fn handle(
    mut request: Request,
    store: &mut Store,
    directory: &Path,
    port: u16,
    gateway: Option<&gateway::Gateway>,
    events: &events::EventLog,
) -> Result<()> {
    let hosts = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    let supplied_hosts: Vec<_> = request
        .headers()
        .iter()
        .filter(|h| h.field.equiv("Host"))
        .collect();
    if supplied_hosts.len() != 1 || !hosts.iter().any(|h| h == supplied_hosts[0].value.as_str()) {
        json(
            request,
            403,
            serde_json::json!({"error":"local Host required"}),
        );
        return Ok(());
    }
    let host = supplied_hosts[0].value.as_str().to_owned();
    if request.url() == "/"
        || request.url() == "/api/mode"
        || request.url() == "/favicon.ico"
        || request.url() == "/manifest.webmanifest"
        || request.url() == "/sw.js"
        || request.url().starts_with("/admin/")
    {
        // Local OS users administer this development service. Reject browser cross-origin
        // requests, DNS rebinding and simple/form requests; never enable CORS.
        let origins: Vec<_> = request
            .headers()
            .iter()
            .filter(|h| h.field.equiv("Origin"))
            .collect();
        let foreign_origin = origins.len() > 1
            || origins
                .first()
                .is_some_and(|h| h.value.as_str() != format!("http://{host}"));
        let safe_top_level_navigation = matches!(request.method(), &Method::Get | &Method::Head)
            && request.url() == "/"
            && request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Sec-Fetch-Mode") && h.value.as_str() == "navigate")
            && request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Sec-Fetch-Dest") && h.value.as_str() == "document");
        let foreign_site = !safe_top_level_navigation
            && request.headers().iter().any(|h| {
                h.field.equiv("Sec-Fetch-Site")
                    && !["same-origin", "none"].contains(&h.value.as_str())
            });
        if foreign_origin || foreign_site {
            json(
                request,
                403,
                serde_json::json!({"error":"same-origin admin access required"}),
            );
            return Ok(());
        }
        match (request.method(), request.url()) {
            (&Method::Get, "/api/mode") => json(request, 200, serde_json::json!({"mode": "local"})),
            (&Method::Get, "/") => reply(
                request,
                200,
                include_bytes!("../web/index.html").to_vec(),
                "text/html; charset=utf-8",
            ),
            (&Method::Head, "/") => reply(request, 200, Vec::new(), "text/html; charset=utf-8"),
            (&Method::Get, "/favicon.ico") | (&Method::Get, "/admin/favicon.svg") => reply(
                request,
                200,
                include_bytes!("../web/favicon.svg").to_vec(),
                "image/svg+xml",
            ),
            (&Method::Get, "/admin/app.css") => reply(
                request,
                200,
                include_bytes!("../web/app.css").to_vec(),
                "text/css; charset=utf-8",
            ),
            (&Method::Get, "/admin/brand-mark.svg") => reply(
                request,
                200,
                include_bytes!("../web/hub-mark.svg").to_vec(),
                "image/svg+xml",
            ),
            (&Method::Get, "/admin/brand.js") => reply(
                request,
                200,
                include_bytes!("../web/brand.js").to_vec(),
                "application/javascript",
            ),
            (&Method::Get, "/manifest.webmanifest") => reply(
                request,
                200,
                include_bytes!("../web/manifest.webmanifest").to_vec(),
                "application/manifest+json; charset=utf-8",
            ),
            (&Method::Get, "/sw.js") => reply_with_headers(
                request,
                200,
                include_bytes!("../web/sw.js").to_vec(),
                "text/javascript; charset=utf-8",
                &[("Service-Worker-Allowed", "/")],
            ),
            (&Method::Get, "/admin/pwa.js") => reply(
                request,
                200,
                include_bytes!("../web/pwa.js").to_vec(),
                "text/javascript; charset=utf-8",
            ),
            (&Method::Get, "/admin/icon-192.png") => reply(
                request,
                200,
                include_bytes!("../web/icon-192.png").to_vec(),
                "image/png",
            ),
            (&Method::Get, "/admin/icon-512.png") => reply(
                request,
                200,
                include_bytes!("../web/icon-512.png").to_vec(),
                "image/png",
            ),
            (&Method::Get, "/admin/apple-touch-icon.png") => reply(
                request,
                200,
                include_bytes!("../web/apple-touch-icon.png").to_vec(),
                "image/png",
            ),
            (&Method::Get, "/admin/app.js") => reply(
                request,
                200,
                include_bytes!("../web/app.js").to_vec(),
                "text/javascript; charset=utf-8",
            ),
            _ => {
                if !request
                    .headers()
                    .iter()
                    .any(|h| h.field.equiv("X-Prism-Admin") && h.value.as_str() == "1")
                {
                    json(
                        request,
                        403,
                        serde_json::json!({"error":"admin request header required"}),
                    );
                    return Ok(());
                }
                match (request.method(), request.url()) {
                    (&Method::Get, "/admin/status") => {
                        json(request, 200, admin_status(store, directory, gateway)?)
                    }
                    (&Method::Get, "/admin/logs") => {
                        json(request, 200, serde_json::json!({"events": events.recent()}))
                    }
                    (&Method::Get, "/admin/update/check") => {
                        match updater::check_for_update(None) {
                            Ok(info) => json(request, 200, serde_json::to_value(info)?),
                            Err(error) => json(request, 502, serde_json::json!({"error": error})),
                        }
                    }
                    (&Method::Post, "/admin/update/apply") => {
                        match updater::apply_update(None, false) {
                            Ok(applied) => {
                                events.record(
                                    "info",
                                    "update",
                                    format!(
                                        "Updated Hub to v{}; restarting service",
                                        applied.version
                                    ),
                                );
                                json(request, 200, serde_json::to_value(applied)?);
                                updater::schedule_process_restart();
                            }
                            Err(error) => json(request, 400, serde_json::json!({"error": error})),
                        }
                    }
                    (&Method::Get, path) if path.starts_with("/admin/backups/") => {
                        let parts: Vec<_> = path[15..].split('/').collect();
                        if !(1..=2).contains(&parts.len())
                            || parts
                                .iter()
                                .any(|p| p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
                        {
                            json(request, 404, serde_json::json!({"error":"not found"}));
                        } else if parts.len() == 1 {
                            let snapshots = store.recovery_list(parts[0])?;
                            json(request, 200, serde_json::json!({"snapshots":snapshots}));
                        } else if let Some(bytes) = store.recovery_get(parts[0], parts[1])? {
                            reply(request, 200, bytes, "application/octet-stream");
                        } else {
                            json(request, 404, serde_json::json!({"error":"not found"}));
                        }
                    }
                    (&Method::Get, path) if path.starts_with("/admin/pairing/") => {
                        let id = &path[15..];
                        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                            json(request, 404, serde_json::json!({"error":"not found"}));
                        } else {
                            let state = store.pairing_status(id)?;
                            json(request, 200, serde_json::json!({"state":state}));
                        }
                    }
                    (&Method::Post, "/admin/pairing") => {
                        if let Some(gateway) =
                            gateway.filter(|g| g.alive.load(std::sync::atomic::Ordering::SeqCst))
                        {
                            let (secret, expires) = store.create_pairing()?;
                            let code = format!(
                                "homeberry-hub:v1|{}|{}|{}|{}",
                                gateway.endpoint, gateway.fingerprint, secret, expires
                            );
                            let qr = qrcode::QrCode::new(code.as_bytes())?
                                .render::<qrcode::render::svg::Color>()
                                .min_dimensions(300, 300)
                                .build();
                            json(
                                request,
                                200,
                                serde_json::json!({"code":code,"qr":qr,"expires":expires,"id":homeberry_hub::digest(secret.as_bytes())}),
                            );
                        } else {
                            json(
                                request,
                                409,
                                serde_json::json!({"error":"Secure listener is unavailable. Restart the Hub using the current installer."}),
                            );
                        }
                    }
                    (&Method::Post, "/admin/network/disable") => {
                        store.set_network_enabled(false)?;
                        if let Some(g) = gateway {
                            *g.enrollments.lock().unwrap() = enrollment::Enrollments::default();
                        }
                        events.record("warn", "admin", "Local connections disabled by admin");
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    (&Method::Post, path) if path.starts_with("/admin/revoke/") => {
                        store.revoke(&path[14..])?;
                        events.record("warn", "admin", "Device access revoked by admin");
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    (&Method::Post, path) if path.starts_with("/admin/theme/") => {
                        store.set_theme_device(&path[13..])?;
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    (&Method::Post, path)
                        if path.starts_with("/admin/devices/") && path.ends_with("/rename") =>
                    {
                        let id = path[15..path.len() - 7].to_owned();
                        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                            json(request, 404, serde_json::json!({"error":"not found"}));
                            return Ok(());
                        }
                        if !request.headers().iter().any(|h| {
                            h.field.equiv("Content-Type") && h.value.as_str() == "application/json"
                        }) || !request.body_length().is_some_and(|n| n <= 512)
                        {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"bounded JSON payload required"}),
                            );
                            return Ok(());
                        }
                        use std::io::Read;
                        let mut bytes = Vec::new();
                        request.as_reader().take(513).read_to_end(&mut bytes)?;
                        let parsed = serde_json::from_slice::<serde_json::Value>(&bytes);
                        let name = parsed
                            .as_ref()
                            .ok()
                            .and_then(|v| v.get("name"))
                            .and_then(|v| v.as_str());
                        match name {
                            Some(n) if store.rename_device(&id, n).is_ok() => {
                                events.record("info", "admin", "Device renamed by admin");
                                json(request, 200, admin_status(store, directory, gateway)?);
                            }
                            _ => json(
                                request,
                                400,
                                serde_json::json!({"error":"Use a device name between 1 and 60 characters."}),
                            ),
                        }
                    }
                    (&Method::Post, "/admin/config") => {
                        if !request.headers().iter().any(|h| {
                            h.field.equiv("Content-Type") && h.value.as_str() == "application/json"
                        }) || !request.body_length().is_some_and(|n| n <= 2048)
                        {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"bounded JSON configuration required"}),
                            );
                            return Ok(());
                        }
                        use std::io::Read;
                        let mut bytes = Vec::new();
                        request.as_reader().take(2049).read_to_end(&mut bytes)?;
                        let config = serde_json::from_slice::<HubConfig>(&bytes);
                        if bytes.len() > 2048 || config.as_ref().is_err() {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"invalid configuration"}),
                            );
                        } else if store.configure(config?).is_err() {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"Use a Hub name between 1 and 60 characters."}),
                            );
                        } else {
                            json(request, 200, admin_status(store, directory, gateway)?);
                        }
                    }
                    (&Method::Post, "/admin/remote-access") => {
                        if !request.headers().iter().any(|h| {
                            h.field.equiv("Content-Type") && h.value.as_str() == "application/json"
                        }) || !request.body_length().is_some_and(|n| n <= 2048)
                        {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"bounded JSON payload required"}),
                            );
                            return Ok(());
                        }
                        use std::io::Read;
                        let mut bytes = Vec::new();
                        request.as_reader().take(2049).read_to_end(&mut bytes)?;
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct RemoteAccessPayload {
                            endpoint: Option<String>,
                        }
                        match serde_json::from_slice::<RemoteAccessPayload>(&bytes) {
                            Ok(payload) => match remote_access::write_custom_direct_endpoint(
                                directory,
                                payload.endpoint.as_deref(),
                            ) {
                                Ok(saved) => {
                                    events.record(
                                        "info",
                                        "admin",
                                        if saved.is_some() {
                                            "Custom remote access address updated"
                                        } else {
                                            "Remote access reset to automatic detection"
                                        },
                                    );
                                    json(request, 200, admin_status(store, directory, gateway)?);
                                }
                                Err(err) => json(
                                    request,
                                    400,
                                    serde_json::json!({"error": err.to_string()}),
                                ),
                            },
                            Err(_) => json(
                                request,
                                400,
                                serde_json::json!({"error":"invalid remote access payload"}),
                            ),
                        }
                    }
                    (&Method::Post, "/admin/remote-access/relay/enable") => {
                        let Some(g) = gateway else {
                            json(
                                request,
                                503,
                                serde_json::json!({"error":"secure LAN gateway must be active before enabling remote relay"}),
                            );
                            return Ok(());
                        };
                        use std::io::Read;
                        let mut bytes = Vec::new();
                        request.as_reader().take(2049).read_to_end(&mut bytes)?;
                        #[derive(serde::Deserialize, Default)]
                        #[serde(deny_unknown_fields)]
                        struct RelayEnablePayload {
                            #[serde(default)]
                            api_url: Option<String>,
                            #[serde(default)]
                            enrollment_token: Option<String>,
                        }
                        let payload = if bytes.is_empty() {
                            Ok(RelayEnablePayload::default())
                        } else {
                            serde_json::from_slice::<RelayEnablePayload>(&bytes)
                        };
                        match payload {
                            Ok(payload) => match g.relay_connector.enable_blocking(
                                payload.api_url.as_deref(),
                                payload.enrollment_token.as_deref(),
                            ) {
                                Ok(cfg) => {
                                    events.record(
                                        "info",
                                        "relay",
                                        format!("Away-from-home relay enabled ({})", cfg.endpoint),
                                    );
                                    json(request, 200, admin_status(store, directory, gateway)?);
                                }
                                Err(err) => json(
                                    request,
                                    400,
                                    serde_json::json!({"error": err.to_string()}),
                                ),
                            },
                            Err(_) => json(
                                request,
                                400,
                                serde_json::json!({"error":"invalid relay enable payload"}),
                            ),
                        }
                    }
                    (&Method::Post, "/admin/remote-access/relay/disable") => {
                        let Some(g) = gateway else {
                            json(
                                request,
                                503,
                                serde_json::json!({"error":"secure LAN gateway unavailable"}),
                            );
                            return Ok(());
                        };
                        match g.relay_connector.disable_blocking() {
                            Ok(()) => {
                                events.record("info", "relay", "Away-from-home relay disabled");
                                json(request, 200, admin_status(store, directory, gateway)?);
                            }
                            Err(err) => {
                                json(request, 400, serde_json::json!({"error": err.to_string()}))
                            }
                        }
                    }
                    (&Method::Post, "/admin/password") => {
                        if !request.headers().iter().any(|h| {
                            h.field.equiv("Content-Type") && h.value.as_str() == "application/json"
                        }) || !request.body_length().is_some_and(|n| n <= 512)
                        {
                            json(
                                request,
                                400,
                                serde_json::json!({"error":"bounded JSON payload required"}),
                            );
                            return Ok(());
                        }
                        use std::io::Read;
                        let mut bytes = Vec::new();
                        request.as_reader().take(513).read_to_end(&mut bytes)?;
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct PasswordPayload {
                            password: Option<String>,
                        }
                        let parsed = serde_json::from_slice::<PasswordPayload>(&bytes);
                        match parsed {
                            Ok(payload) => {
                                let disabling =
                                    payload.password.as_deref().unwrap_or("").is_empty();
                                match store.set_admin_password(payload.password.as_deref()) {
                                    Ok(()) => {
                                        if let Some(g) = gateway {
                                            g.sessions.revoke_all();
                                        }
                                        events.record(
                                            if disabling { "warn" } else { "info" },
                                            "admin",
                                            if disabling {
                                                "LAN admin access disabled by admin"
                                            } else {
                                                "LAN admin password updated by admin"
                                            },
                                        );
                                        json(
                                            request,
                                            200,
                                            admin_status(store, directory, gateway)?,
                                        );
                                    }
                                    Err(err) => json(
                                        request,
                                        400,
                                        serde_json::json!({"error": err.to_string()}),
                                    ),
                                }
                            }
                            Err(_) => json(
                                request,
                                400,
                                serde_json::json!({"error":"invalid password payload"}),
                            ),
                        }
                    }
                    _ => json(request, 404, serde_json::json!({"error":"not found"})),
                }
            }
        }
        return Ok(());
    }
    // Backup credentials remain unavailable to browser clients.
    if request.headers().iter().any(|h| h.field.equiv("Origin")) {
        json(
            request,
            403,
            serde_json::json!({"error":"browser clients are not supported"}),
        );
        return Ok(());
    }
    if request.method() == &Method::Get && request.url() == "/v1/health" {
        json(
            request,
            200,
            serde_json::json!({"service":"homeberry-hub","protocol":1,"mode":"local-development","capabilities":["encrypted-backups"]}),
        );
        return Ok(());
    }
    let auth: Vec<_> = request
        .headers()
        .iter()
        .filter(|h| h.field.equiv("Authorization"))
        .collect();
    let token = if auth.len() == 1 {
        auth[0].value.as_str().strip_prefix("Bearer ")
    } else {
        None
    };
    let vault = match token {
        Some(token) => store.authorize(token)?,
        None => None,
    };
    let Some(vault) = vault else {
        json(request, 401, serde_json::json!({"error":"unauthorized"}));
        return Ok(());
    };
    match (request.method(), request.url()) {
        (&Method::Get, "/v1/backups") => {
            json(
                request,
                200,
                serde_json::json!({"snapshots":store.list(&vault)?,"hub_name":store.config()?.name}),
            );
        }
        (&Method::Post, "/v1/backups") => {
            let Some(length) = request.body_length() else {
                json(
                    request,
                    411,
                    serde_json::json!({"error":"Content-Length required"}),
                );
                return Ok(());
            };
            if !(35..=MAX_ARCHIVE).contains(&length) {
                json(
                    request,
                    413,
                    serde_json::json!({"error":"invalid backup size"}),
                );
                return Ok(());
            }
            let mut bytes = Vec::with_capacity(length);
            use std::io::Read;
            request
                .as_reader()
                .take((MAX_ARCHIVE + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() != length {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"incomplete backup"}),
                );
                return Ok(());
            }
            match store.put(&vault, &bytes) {
                Ok(receipt) => json(
                    request,
                    200,
                    serde_json::json!({"receipt":receipt,"durability":"hub-storage"}),
                ),
                Err(_) => json(
                    request,
                    422,
                    serde_json::json!({"error":"backup rejected; check envelope, storage capacity, and vault quota"}),
                ),
            }
        }
        (&Method::Get, path) if path.starts_with("/v1/backups/") => {
            let id = &path[12..];
            if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                json(request, 404, serde_json::json!({"error":"not found"}));
            } else if let Some(bytes) = store.get(&vault, id)? {
                reply(request, 200, bytes, "application/octet-stream");
            } else {
                json(request, 404, serde_json::json!({"error":"not found"}));
            }
        }
        _ => json(request, 404, serde_json::json!({"error":"not found"})),
    }
    Ok(())
}

fn admin_status(
    store: &mut Store,
    directory: &Path,
    gateway: Option<&gateway::Gateway>,
) -> Result<serde_json::Value> {
    let mut status = store.admin_status()?;
    status["secure_listener"] = gateway
        .is_some_and(|g| g.alive.load(std::sync::atomic::Ordering::SeqCst))
        .into();
    status["remote_access"] = serde_json::to_value(remote_access::status_with_relay(
        directory,
        gateway.map(|g| g.relay_connector.status()),
    ))?;
    if let Some(ip) = install::detect_lan_ipv4() {
        status["lan_url"] = format!("https://{ip}:8789/").into();
    }
    if let Some(g) = gateway {
        status["gateway_endpoint"] = g.endpoint.clone().into();
    }
    Ok(status)
}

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
        if handle(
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
