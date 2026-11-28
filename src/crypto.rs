use std::fs::{self, File};
use std::io::{self, BufReader};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::hmac;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::HMAC_TAG_LEN;

pub const MAX_FRAME_SIZE: usize = 1024 * 1024;
const HEADER_META_LEN: usize = 16;
const MAX_CLOCK_SKEW_SECS: u64 = 30;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub fn load_certs(filename: &str) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let certfile = File::open(filename)?;
    let mut reader = BufReader::new(certfile);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    Ok(certs)
}

pub fn load_private_key(filename: &str) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let keyfile = File::open(filename)?;
    let mut reader = BufReader::new(keyfile);
    let key = rustls_pemfile::private_key(&mut reader)?
        .ok_or("Закрытый ключ не найден в файле")?;
    Ok(key)
}

pub fn load_root_store(filename: &str) -> Result<RootCertStore, Box<dyn std::error::Error>> {
    let mut root_store = RootCertStore::empty();
    for cert in load_certs(filename)? {
        root_store.add(cert)?;
    }
    Ok(root_store)
}

pub fn load_secret_from_file(path: &str) -> io::Result<Vec<u8>> {
    let content = fs::read_to_string(path)?;
    Ok(content.trim().as_bytes().to_vec())
}

pub struct KeyRing {
    current: Vec<u8>,
    previous: Option<Vec<u8>>,
}

impl KeyRing {
    pub fn new(initial_secret: &[u8]) -> Arc<RwLock<Self>> {
        Arc::new(RwLock::new(Self {
            current: initial_secret.to_vec(),
            previous: None,
        }))
    }

    pub fn rotate(&mut self, new_secret: &[u8]) {
        self.previous = Some(std::mem::replace(&mut self.current, new_secret.to_vec()));
        tracing::info!(event_type = "key_rotated", "Выполнен поворот (ротация) статического ключа HMAC");
    }
}

pub struct SessionGuard {
    send_seq: u64,
    recv_seq: u64,
    primary_key: hmac::Key,
    fallback_key: Option<hmac::Key>,
}

impl SessionGuard {
    pub fn from_ekm_with_keyring(
        tls_ekm: [u8; 32],
        keyring: &Arc<RwLock<KeyRing>>,
    ) -> Self {
        let ring = keyring.read().unwrap();

        let derive = |secret: &[u8]| -> hmac::Key {
            let master = hmac::Key::new(hmac::HMAC_SHA256, secret);
            let derived = hmac::sign(&master, &tls_ekm);
            hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref())
        };

        let primary_key = derive(&ring.current);
        let fallback_key = ring.previous.as_ref().map(|prev| derive(prev));

        Self {
            send_seq: 0,
            recv_seq: 0,
            primary_key,
            fallback_key,
        }
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn verify_with_rotation(&self, data: &[u8], tag: &[u8]) -> Result<(), ()> {
        if hmac::verify(&self.primary_key, data, tag).is_ok() {
            return Ok(());
        }
        if let Some(ref fb_key) = self.fallback_key {
            if hmac::verify(fb_key, data, tag).is_ok() {
                return Ok(());
            }
        }
        Err(())
    }

    pub async fn send_frame<W>(&mut self, writer: &mut W, payload: &[u8]) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        self.send_seq = self.send_seq.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "Переполнение счётчика пакетов")
        })?;
        let timestamp = Self::current_timestamp();

        let body_len = HEADER_META_LEN + payload.len();
        let mut body = Vec::with_capacity(body_len + HMAC_TAG_LEN);
        body.extend_from_slice(&self.send_seq.to_be_bytes());
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(payload);

        let tag = hmac::sign(&self.primary_key, &body);
        body.extend_from_slice(tag.as_ref());

        let frame_len = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Пакет слишком велик"))?;

        timeout(IO_TIMEOUT, async {
            writer.write_all(&frame_len.to_be_bytes()).await?;
            writer.write_all(&body).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Таймаут отправки кадра"))?
    }

    pub async fn recv_frame<R>(&mut self, reader: &mut R) -> io::Result<Option<Vec<u8>>>
    where
        R: AsyncRead + Unpin,
    {
        let mut len_buf = [0u8; 4];
        match timeout(IO_TIMEOUT, reader.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Таймаут ожидания нового кадра",
                ))
            }
        }

        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len <= HEADER_META_LEN + HMAC_TAG_LEN || frame_len > MAX_FRAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Некорректный размер кадра",
            ));
        }

        let mut frame_buf = vec![0u8; frame_len];
        timeout(IO_TIMEOUT, reader.read_exact(&mut frame_buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Таймаут чтения тела кадра"))??;

        let (signed_data, received_tag) = frame_buf.split_at(frame_len - HMAC_TAG_LEN);

        self.verify_with_rotation(signed_data, received_tag)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Неверная сессионная подпись HMAC"))?;

        let seq_num = u64::from_be_bytes(signed_data[0..8].try_into().unwrap());
        let timestamp = u64::from_be_bytes(signed_data[8..16].try_into().unwrap());
        let payload = &signed_data[16..];

        if seq_num <= self.recv_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Replay-атака: seq={} <= {}", seq_num, self.recv_seq),
            ));
        }

        let now = Self::current_timestamp();
        if now.abs_diff(timestamp) > MAX_CLOCK_SKEW_SECS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Временная метка пакета вне допустимого окна",
            ));
        }

        self.recv_seq = seq_num;
        Ok(Some(payload.to_vec()))
    }
}
