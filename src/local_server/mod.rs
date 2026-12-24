mod admin;

use crate::{events, gateway, install, remote_access};
use homeberry_hub::{MAX_ARCHIVE, Result, Store, web_assets};
use std::{io::Cursor, path::Path};
use tiny_http::{Header, Method, Request, Response};

fn apply_security_headers<R: std::io::Read>(
    mut response: Response<R>,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
) -> Response<R> {
    response = response.with_status_code(status);
    for (name, value) in [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
        ("Referrer-Policy", "no-referrer"),
    ]
    .into_iter()
    .chain(extra_headers.iter().copied())
    {
        if let Ok(header) = Header::from_bytes(name, value) {
            response = response.with_header(header);
        }
    }
    response
}

pub(super) fn reply(request: Request, status: u16, body: Vec<u8>, content_type: &str) {
    let response = apply_security_headers(Response::from_data(body), status, content_type, &[]);
    let _ = request.respond(response);
}

fn reply_static(
    request: Request,
    status: u16,
    body: &'static [u8],
    content_type: &str,
    extra_headers: &[(&str, &str)],
) {
    let response = apply_security_headers(
        Response::new(
            tiny_http::StatusCode(status),
            Vec::new(),
            Cursor::new(body),
            Some(body.len()),
            None,
        ),
        status,
        content_type,
        extra_headers,
    );
    let _ = request.respond(response);
}

pub(super) fn json(request: Request, status: u16, body: serde_json::Value) {
    let payload = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    reply(request, status, payload, "application/json");
}

pub(super) fn admin_status(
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
    status["ai_addon"] = serde_json::to_value(crate::ai_addon::public_status(directory))?;
    if let Some(ip) = install::detect_lan_ipv4() {
        status["lan_url"] = format!("https://{ip}:8789/").into();
    }
    if let Some(g) = gateway {
        status["gateway_endpoint"] = g.endpoint.clone().into();
    }
    Ok(status)
}

pub(crate) fn handle(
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
        if matches!(request.method(), &Method::Get | &Method::Head) {
            let url = request.url();
            if url == "/api/mode" {
                json(request, 200, serde_json::json!({"mode": "local"}));
                return Ok(());
            }
            if let Some(asset) = web_assets::lookup(url) {
                let body: &'static [u8] = if matches!(request.method(), &Method::Head) {
                    &[]
                } else {
                    asset.bytes
                };
                let extra: &[(&str, &str)] = if asset.is_service_worker {
                    &[("Service-Worker-Allowed", "/")]
                } else {
                    &[]
                };
                reply_static(request, 200, body, asset.content_type, extra);
                return Ok(());
            }
        }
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
        return admin::handle_admin(request, store, directory, gateway, events);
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
