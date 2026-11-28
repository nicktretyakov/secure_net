use std::sync::Arc;

use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use secure_net_ids::crypto::{KeyRing, SessionGuard};
use secure_net_ids::EXPORTER_LABEL;

fn create_test_tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();

    let mut root_store = RootCertStore::empty();
    root_store.add(cert_der).unwrap();

    let client_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    (Arc::new(server_config), Arc::new(client_config))
}

#[tokio::test]
async fn test_tampering_and_replay_protection() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (server_cfg, client_cfg) = create_test_tls_configs();
    let keyring = KeyRing::new(b"test-secret-key-v1");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let server_keyring = keyring.clone();

    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls_stream = acceptor.accept(stream).await.unwrap();

        let mut tls_ekm = [0u8; 32];
        tls_stream
            .get_ref()
            .1
            .export_keying_material(&mut tls_ekm, EXPORTER_LABEL, None)
            .unwrap();

        let mut guard = SessionGuard::from_ekm_with_keyring(tls_ekm, &server_keyring);

        let msg1 = guard.recv_frame(&mut tls_stream).await.unwrap().unwrap();
        assert_eq!(msg1, b"Valid telemetry #1");
        guard.send_frame(&mut tls_stream, b"ACK 1").await.unwrap();

        let err_res = guard.recv_frame(&mut tls_stream).await;
        assert!(err_res.is_err(), "Сервер должен отклонить повторённый или подменённый кадр!");
    });

    let stream = TcpStream::connect(server_addr).await.unwrap();
    let connector = TlsConnector::from(client_cfg);
    let domain = ServerName::try_from("localhost").unwrap();
    let mut tls_stream = connector.connect(domain, stream).await.unwrap();

    let mut client_ekm = [0u8; 32];
    tls_stream
        .get_ref()
        .1
        .export_keying_material(&mut client_ekm, EXPORTER_LABEL, None)
        .unwrap();

    let mut client_guard = SessionGuard::from_ekm_with_keyring(client_ekm, &keyring);
    client_guard.send_frame(&mut tls_stream, b"Valid telemetry #1").await.unwrap();

    let ack = client_guard.recv_frame(&mut tls_stream).await.unwrap().unwrap();
    assert_eq!(ack, b"ACK 1");

    // Имитация Replay-атаки: сброшенный счётчик seq_num = 1
    let mut rogue_guard = SessionGuard::from_ekm_with_keyring(client_ekm, &keyring);
    rogue_guard.send_frame(&mut tls_stream, b"Replayed telemetry #1").await.unwrap();

    server_handle.await.unwrap();
}
