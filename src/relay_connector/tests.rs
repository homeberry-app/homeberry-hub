use super::config::{clear_connector_config, encode_hex, validate_api_url, write_connector_config};
use super::*;

#[test]
fn validates_api_urls_strictly() {
    assert!(validate_api_url("https://relay.homeberry.app").is_ok());
    assert!(validate_api_url("https://relay.homeberry.app/").is_ok());
    assert!(validate_api_url("http://127.0.0.1:8080").is_ok());
    assert!(validate_api_url("http://relay.example.com").is_err());
    assert!(validate_api_url("https://user@relay.example.com").is_err());
    assert!(validate_api_url("https://relay.example.com?x=1").is_err());
}

#[test]
fn round_trips_private_connector_config() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ConnectorConfig {
        api_url: "https://relay.homeberry.app".to_owned(),
        relay: "relay.homeberry.app:8443".to_owned(),
        server_name: "relay.homeberry.app".to_owned(),
        endpoint: "https://relay.homeberry.app:8443".to_owned(),
        route: encode_hex(&[0x11; 32]),
        hub_token: encode_hex(&[0x22; 32]),
        certificate_pem: None,
    };
    write_connector_config(dir.path(), &cfg).unwrap();
    let loaded = read_connector_config(dir.path()).unwrap().unwrap();
    assert_eq!(loaded.route, cfg.route);
    assert_eq!(loaded.endpoint, cfg.endpoint);
    clear_connector_config(dir.path());
    assert!(read_connector_config(dir.path()).unwrap().is_none());
}
