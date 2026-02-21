//! TLS server endpoints for integration testing.

use std::path::PathBuf;
use weaver::{
    frontend::{extras::json::Json, handler::HandlerFn, response::ResponsePart},
    server::{BindParams, Server, ServerConfigBuilder},
    tls::TlsConfig,
};

/// Get certificate directory from environment or use default.
fn get_cert_dir() -> PathBuf {
    std::env::var("TLS_CERT_DIR")
        .unwrap_or_else(|_| "./certs".to_string())
        .into()
}

/// Run a basic TLS server on port 18990.
pub fn run_tls_server() -> Result<(), String> {
    let cert_dir = get_cert_dir();

    let tls_config =
        TlsConfig::new(cert_dir.join("server.crt"), cert_dir.join("server.key"));

    let mut server = Server::new(
        ServerConfigBuilder::default()
            .bind(BindParams {
                host: "127.0.0.1".into(),
                port: 18990,
            })
            .tls(Some(tls_config))
            .build()
            .unwrap(),
    );

    server
        .get("/tls/echo", HandlerFn::new(tls_echo_endpoint))
        .map_err(|e| e.to_string())?;
    server
        .post("/tls/json", HandlerFn::new(tls_json_endpoint))
        .map_err(|e| e.to_string())?;
    server
        .get("/tls/info", HandlerFn::new(tls_info_endpoint))
        .map_err(|e| e.to_string())?;

    server
        .into_fiber()
        .map_err(|e| e.to_string())?
        .start()
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;

    Ok(())
}

/// Run a mTLS server (requires client certificates) on port 18991.
pub fn run_mtls_server() -> Result<(), String> {
    let cert_dir = get_cert_dir();

    let tls_config = TlsConfig::new(cert_dir.join("server.crt"), cert_dir.join("server.key"))
        .with_ca(cert_dir.join("ca.crt")); // Enable client cert verification

    let mut server = Server::new(
        ServerConfigBuilder::default()
            .bind(BindParams {
                host: "127.0.0.1".into(),
                port: 18991,
            })
            .tls(Some(tls_config))
            .build()
            .unwrap(),
    );

    server
        .get("/mtls/whoami", HandlerFn::new(mtls_whoami_endpoint))
        .map_err(|e| e.to_string())?;

    server
        .into_fiber()
        .map_err(|e| e.to_string())?
        .start()
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;

    Ok(())
}

/// Run a TLS server with password-protected key on port 18992.
pub fn run_tls_password_server() -> Result<(), String> {
    let cert_dir = get_cert_dir();

    let tls_config = TlsConfig::new(
        cert_dir.join("server-encrypted.crt"),
        cert_dir.join("server-encrypted.key"),
    )
    .with_password_file(cert_dir.join("server.password"));

    let mut server = Server::new(
        ServerConfigBuilder::default()
            .bind(BindParams {
                host: "127.0.0.1".into(),
                port: 18992,
            })
            .tls(Some(tls_config))
            .build()
            .unwrap(),
    );

    server
        .get("/encrypted/ping", HandlerFn::new(encrypted_ping_endpoint))
        .map_err(|e| e.to_string())?;

    server
        .into_fiber()
        .map_err(|e| e.to_string())?
        .start()
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;

    Ok(())
}

// --- Handlers ---

async fn tls_echo_endpoint() -> impl ResponsePart {
    "TLS connection successful".to_string()
}

async fn tls_json_endpoint(Json(value): Json<serde_json::Value>) -> impl ResponsePart {
    Json(serde_json::json!({
        "received": value,
        "tls": true
    }))
}

async fn tls_info_endpoint() -> impl ResponsePart {
    Json(serde_json::json!({
        "protocol": "https",
        "server": "weaver"
    }))
}

async fn mtls_whoami_endpoint() -> impl ResponsePart {
    Json(serde_json::json!({
        "authenticated": true,
        "method": "mtls"
    }))
}

async fn encrypted_ping_endpoint() -> impl ResponsePart {
    "pong".to_string()
}
