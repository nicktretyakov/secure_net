use std::env;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::info;

use secure_net_ids::crypto::{
    load_root_store, load_secret_from_file, KeyRing, SessionGuard,
};
use secure_net_ids::telemetry::init_logging;
use secure_net_ids::EXPORTER_LABEL;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging("secure_net_client");

    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Не удалось инициализировать криптопровайдер rustls");

    let cert_path = env::var("TLS_CERT_PATH").unwrap_or_else(|_| "certs/server_cert.pem".to_string());
    let secret_path = env::var("SECRET_KEY_PATH").unwrap_or_else(|_| "config/secret.key".to_string());
    let server_addr = env::var("SERVER_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());

    let root_store = load_root_store(&cert_path)?;
    let secret = load_secret_from_file(&secret_path)?;
    let keyring = KeyRing::new(&secret);

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let domain = ServerName::try_from("localhost")?;

    let stream = TcpStream::connect(&server_addr).await?;
    let mut tls_stream = connector.connect(domain, stream).await?;
    info!(server_addr = %server_addr, "TLS-соединение с сервером установлено");

    let mut tls_ekm = [0u8; 32];
    tls_stream
        .get_ref()
        .1
        .export_keying_material(&mut tls_ekm, EXPORTER_LABEL, None)?;

    let mut guard = SessionGuard::from_ekm_with_keyring(tls_ekm, &keyring);

    for i in 1..=3 {
        let msg = format!("Telemetry frame #{}: CPU=42%, TEMP=55C", i);
        guard.send_frame(&mut tls_stream, msg.as_bytes()).await?;

        if let Some(reply) = guard.recv_frame(&mut tls_stream).await? {
            info!(
                frame = i,
                reply = %String::from_utf8_lossy(&reply),
                "Получено подтверждение от сервера"
            );
        }
    }

    Ok(())
}
