//! Embedded web dashboard and PWA assets shared across local (`tiny_http`),
//! LAN HTTPS (`gateway`), and Cloud Hub (`cloud`) HTTP servers without per-request copies.
//!
//! `index.html` and `sw.js` are automatically stamped once at startup with `CARGO_PKG_VERSION`
//! so every Hub OTA update seamlessly busts browser and PWA caches with zero manual hard refresh.

use std::sync::OnceLock;

const HUB_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug)]
pub struct WebAsset {
    pub bytes: &'static [u8],
    pub content_type: &'static str,
    pub is_service_worker: bool,
}

fn versioned_index_html() -> &'static [u8] {
    static INDEX: OnceLock<Vec<u8>> = OnceLock::new();
    INDEX
        .get_or_init(|| {
            let raw = include_str!("../web/index.html");
            let stamped = raw
                .replace(
                    "href=\"/admin/app.css\"",
                    &format!("href=\"/admin/app.css?v={HUB_VERSION}\""),
                )
                .replace(
                    "src=\"/admin/brand.js\"",
                    &format!("src=\"/admin/brand.js?v={HUB_VERSION}\""),
                )
                .replace(
                    "src=\"/admin/app.js\"",
                    &format!("src=\"/admin/app.js?v={HUB_VERSION}\""),
                );
            stamped.into_bytes()
        })
        .as_slice()
}

fn versioned_service_worker() -> &'static [u8] {
    static SW: OnceLock<Vec<u8>> = OnceLock::new();
    SW.get_or_init(|| {
        let raw = include_str!("../web/sw.js");
        let stamped = raw
            .replace(
                "\"homeberry-hub-shell-v2\"",
                &format!("\"homeberry-hub-shell-v{HUB_VERSION}\""),
            )
            .replace(
                "\"/admin/app.css\"",
                &format!("\"/admin/app.css?v={HUB_VERSION}\""),
            )
            .replace(
                "\"/admin/app.js\"",
                &format!("\"/admin/app.js?v={HUB_VERSION}\""),
            )
            .replace(
                "\"/admin/brand.js\"",
                &format!("\"/admin/brand.js?v={HUB_VERSION}\""),
            );
        stamped.into_bytes()
    })
    .as_slice()
}

pub fn lookup(path: &str) -> Option<WebAsset> {
    let clean_path = path.split('?').next().unwrap_or(path);
    let (bytes, content_type, is_service_worker): (&'static [u8], &'static str, bool) =
        match clean_path {
            "/" => (versioned_index_html(), "text/html; charset=utf-8", false),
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
                versioned_service_worker(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_hub_version_into_index_and_service_worker() {
        let html = std::str::from_utf8(lookup("/").unwrap().bytes).unwrap();
        assert!(html.contains(&format!("/admin/app.js?v={HUB_VERSION}")));
        assert!(html.contains(&format!("/admin/app.css?v={HUB_VERSION}")));
        assert!(html.contains(&format!("/admin/brand.js?v={HUB_VERSION}")));

        let sw = std::str::from_utf8(lookup("/sw.js").unwrap().bytes).unwrap();
        assert!(sw.contains(&format!("homeberry-hub-shell-v{HUB_VERSION}")));
        assert!(sw.contains(&format!("/admin/app.js?v={HUB_VERSION}")));

        // Query-string asset lookups still resolve cleanly
        assert!(lookup(&format!("/admin/app.js?v={HUB_VERSION}")).is_some());
    }
}
