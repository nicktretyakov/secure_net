use std::env;
use std::sync::{Arc, RwLock};

use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use secure_net_ids::crypto::{
    load_certs, load_private_key, load_secret_from_file, KeyRing, SessionGuard,
};
use secure_net_ids::telemetry::init_logging;
use secure_net_ids::EXPORTER_LABEL;

fn spawn_sighup_handler(keyring: Arc<RwLock<KeyRing>>, secret_path: String) {
    tokio::spawn(async move {
        let mut sighup = signal(SignalKind::hangup())
            .expect("Не удалось зарегистрировать обработчик SIGHUP");

        while sighup.recv().await.is_some() {
            info!(path = %secret_path, "Получен сигнал SIGHUP. Чтение нового ключа...");
            match load_secret_from_file(&secret_path) {
                Ok(new_secret) if !new_secret.is_empty() => {
                    keyring.write().unwrap().rotate(&new_secret);
                }
                Ok(_) => error!("Файл ключа пуст, ротация отменена"),
                Err(e) => error!(error = %e, "Ошибка чтения файла ключа"),
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging("secure_net_server");

    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Не удалось инициализировать криптопровайдер rustls");

    let cert_path = env::var("TLS_CERT_PATH").unwrap_or_else(|_| "certs/server_cert.pem".to_string());
    let key_path = env::var("TLS_KEY_PATH").unwrap_or_else(|_| "certs/server_key.pem".to_string());
    let secret_path = env::var("SECRET_KEY_PATH").unwrap_or_else(|_| "config/secret.key".to_string());
    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());

    let certs = load_certs(&cert_path)?;
    let key = load_private_key(&key_path)?;
    let initial_secret = load_secret_from_file(&secret_path)?;

    if initial_secret.is_empty() {
        return Err("Файл секретного ключа пуст".into());
    }

    let keyring = KeyRing::new(&initial_secret);
    spawn_sighup_handler(keyring.clone(), secret_path);

    let tls_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(bind_addr = %bind_addr, "TLS-сервер готов к приёму соединений");

    loop {
        let (stream, addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let keyring = keyring.clone();

        tokio::spawn(async move {
            let mut tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(peer_addr = %addr, error = %e, "Ошибка TLS handshake");
                    return;
                }
            };

            let mut tls_ekm = [0u8; 32];
            if let Err(e) = tls_stream
                .get_ref()
                .1
                .export_keying_material(&mut tls_ekm, EXPORTER_LABEL, None)
            {
                error!(peer_addr = %addr, error = %e, "Ошибка экспорта ключей TLS");
                return;
            }

            let mut guard = SessionGuard::from_ekm_with_keyring(tls_ekm, &keyring);

            loop {
                match guard.recv_frame(&mut tls_stream).await {
                    Ok(Some(payload)) => {
                        info!(
                            event_type = "telemetry_received",
                            peer_addr = %addr,
                            bytes = payload.len(),
                            data = %String::from_utf8_lossy(&payload),
                            "Принят и проверен кадр телеметрии"
                        );
                        if let Err(e) = guard.send_frame(&mut tls_stream, b"ACK").await {
                            warn!(peer_addr = %addr, error = %e, "Ошибка отправки ACK");
                            break;
                        }
                    }
                    Ok(None) => {
                        info!(peer_addr = %addr, "Клиент штатно закрыл соединение");
                        break;
                    }
                    Err(e) => {
                        warn!(
                            event_type = "security_violation",
                            peer_addr = %addr,
                            reason = %e,
                            "Нарушение целостности протокола или таймаут, сессия разорвана"
                        );
                        break;
                    }
                }
            }
        });
    }
}
