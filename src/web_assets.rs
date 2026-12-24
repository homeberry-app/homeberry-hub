//! Embedded web dashboard and PWA assets shared across local (`tiny_http`),
//! LAN HTTPS (`gateway`), and Cloud Hub (`cloud`) HTTP servers without per-request copies.

#[derive(Clone, Copy, Debug)]
pub struct WebAsset {
    pub bytes: &'static [u8],
    pub content_type: &'static str,
    pub is_service_worker: bool,
}

pub fn lookup(path: &str) -> Option<WebAsset> {
    let clean_path = path.split('?').next().unwrap_or(path);
    let (bytes, content_type, is_service_worker): (&'static [u8], &'static str, bool) = match clean_path {
        "/" => (
            include_bytes!("../web/index.html"),
            "text/html; charset=utf-8",
            false,
        ),
        "/favicon.ico" | "/admin/favicon.svg" => {
            (include_bytes!("../web/favicon.svg"), "image/svg+xml", false)
        }
        "/admin/app.css" => (
            include_bytes!("../web/app.css"),
            "text/css; charset=utf-8",
            false,
        ),
        "/admin/brand-mark.svg" => (
            include_bytes!("../web/hub-mark.svg"),
            "image/svg+xml",
            false,
        ),
        "/admin/brand.js" => (
            include_bytes!("../web/brand.js"),
            "application/javascript",
            false,
        ),
        "/manifest.webmanifest" => (
            include_bytes!("../web/manifest.webmanifest"),
            "application/manifest+json; charset=utf-8",
            false,
        ),
        "/sw.js" => (
            include_bytes!("../web/sw.js"),
            "text/javascript; charset=utf-8",
            true,
        ),
        "/admin/pwa.js" => (
            include_bytes!("../web/pwa.js"),
            "text/javascript; charset=utf-8",
            false,
        ),
        "/admin/icon-192.png" => (include_bytes!("../web/icon-192.png"), "image/png", false),
        "/admin/icon-512.png" => (include_bytes!("../web/icon-512.png"), "image/png", false),
        "/admin/apple-touch-icon.png" => (
            include_bytes!("../web/apple-touch-icon.png"),
            "image/png",
            false,
        ),
        "/admin/app.js" => (
            include_bytes!("../web/app.js"),
            "text/javascript; charset=utf-8",
            false,
        ),
        _ => return None,
    };
    Some(WebAsset {
        bytes,
        content_type,
        is_service_worker,
    })
}
