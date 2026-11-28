use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use ipnet::Ipv4Net;
use pcap::{Capture, Device};
use tracing::{error, info, warn};

use secure_net_ids::ml_detector::{AnomalyDetector, PacketInfo};
use secure_net_ids::telemetry::init_logging;

const BATCH_SIZE: usize = 64;
const BATCH_TIMEOUT: Duration = Duration::from_millis(50);
const ANOMALY_THRESHOLD: f32 = 0.75;
const BLOCK_TTL: Duration = Duration::from_secs(600);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(15);

pub struct Whitelist {
    networks: Vec<Ipv4Net>,
}

impl Whitelist {
    pub fn from_file(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut networks = Vec::new();
        networks.push(Ipv4Net::from_str("127.0.0.0/8")?);

        if let Ok(content) = fs::read_to_string(path) {
            for (line_num, line) in content.lines().enumerate() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                if trimmed.is_empty() {
                    continue;
                }

                let cidr_str = if trimmed.contains('/') {
                    trimmed.to_string()
                } else {
                    format!("{}/32", trimmed)
                };

                match Ipv4Net::from_str(&cidr_str) {
                    Ok(net) => networks.push(net),
                    Err(e) => warn!(
                        line = line_num + 1,
                        entry = %trimmed,
                        error = %e,
                        "Некорректная запись в белом списке"
                    ),
                }
            }
        } else {
            warn!(path = %path, "Файл белого списка не найден, используется только 127.0.0.0/8");
        }

        info!(count = networks.len(), "Доверенные подсети загружены");
        Ok(Self { networks })
    }

    #[inline]
    pub fn is_trusted(&self, ip: Ipv4Addr) -> bool {
        self.networks.iter().any(|net| net.contains(&ip))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging("ids_sniffer");

    let model_path = env::var("MODEL_PATH").unwrap_or_else(|_| "models/anomaly_detector.onnx".to_string());
    let whitelist_path = env::var("WHITELIST_PATH").unwrap_or_else(|_| "config/whitelist.txt".to_string());

    let whitelist = Whitelist::from_file(&whitelist_path)?;

    let interface_name = env::args().nth(1);
    let device = match interface_name {
        Some(name) => Device::list()?
            .into_iter()
            .find(|d| d.name == name)
            .ok_or_else(|| format!("Интерфейс '{}' не найден", name))?,
        None => Device::lookup()?
            .ok_or("Не удалось найти сетевой интерфейс по умолчанию")?,
    };

    let detector = AnomalyDetector::new(&model_path)?;
    info!(model = %model_path, "ML-модель обнаружения аномалий загружена");

    let mut cap = Capture::from_device(device.clone())?
        .promisc(true)
        .snaplen(1518)
        .timeout(10)
        .open()?;

    cap.filter("ip and tcp", true)?;
    info!(interface = %device.name, "Захват сетевого трафика запущен");

    let mut packet_batch: Vec<PacketInfo> = Vec::with_capacity(BATCH_SIZE);
    let mut last_flush = Instant::now();
    let mut blocked_ips: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut last_cleanup = Instant::now();

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                if let Some(info) = parse_tcp_packet(packet.data, &whitelist) {
                    packet_batch.push(info);
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => error!(error = %e, "Ошибка захвата пакета"),
        }

        if packet_batch.len() >= BATCH_SIZE
            || (!packet_batch.is_empty() && last_flush.elapsed() >= BATCH_TIMEOUT)
        {
            match detector.detect_anomalies(&packet_batch, ANOMALY_THRESHOLD) {
                Ok(anomalous_ips) => {
                    for ip in anomalous_ips {
                        if !blocked_ips.contains_key(&ip) {
                            if let Some(expires_at) = block_ip_linux(ip, BLOCK_TTL, &whitelist) {
                                blocked_ips.insert(ip, expires_at);
                            }
                        }
                    }
                }
                Err(e) => error!(error = %e, "Ошибка инференса ONNX"),
            }

            packet_batch.clear();
            last_flush = Instant::now();
        }

        if last_cleanup.elapsed() >= CLEANUP_INTERVAL {
            if !blocked_ips.is_empty() {
                cleanup_expired_bans(&mut blocked_ips);
            }
            last_cleanup = Instant::now();
        }
    }
}

fn parse_tcp_packet(raw_data: &[u8], whitelist: &Whitelist) -> Option<PacketInfo> {
    let sliced = SlicedPacket::from_ethernet(raw_data).ok()?;

    let src_ip = match sliced.net? {
        NetSlice::Ipv4(ipv4) => ipv4.header().source_addr(),
        _ => return None,
    };

    if whitelist.is_trusted(src_ip) {
        return None;
    }

    let (tcp_window, dst_port, payload) = match sliced.transport? {
        TransportSlice::Tcp(tcp) => {
            let header = tcp.to_header();
            (header.window_size, header.destination_port, tcp.payload())
        }
        _ => return None,
    };

    if payload.is_empty() {
        return None;
    }

    Some(PacketInfo {
        src_ip,
        entropy: calculate_shannon_entropy(payload),
        tcp_window: tcp_window as f32,
        dst_port: dst_port as f32,
        payload_len: payload.len() as f32,
    })
}

fn calculate_shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let len = data.len() as f32;
    counts.iter().fold(0.0, |acc, &count| {
        if count > 0 {
            let p = count as f32 / len;
            acc - p * p.log2()
        } else {
            acc
        }
    })
}

fn block_ip_linux(ip: Ipv4Addr, ttl: Duration, whitelist: &Whitelist) -> Option<Instant> {
    if whitelist.is_trusted(ip) {
        info!(src_ip = %ip, "Блокировка отменена: адрес в белом списке");
        return None;
    }

    let result = Command::new("iptables")
        .args([
            "-I", "INPUT", "1",
            "-s", &ip.to_string(),
            "-m", "comment", "--comment", "secure_net_ids_ban",
            "-j", "DROP",
        ])
        .status();

    match result {
        Ok(status) if status.success() => {
            warn!(
                event_type = "intrusion_detected",
                action = "ip_blocked",
                src_ip = %ip,
                ttl_secs = ttl.as_secs(),
                "Обнаружена сетевая аномалия, IP-адрес заблокирован в фаерволе"
            );
            Some(Instant::now() + ttl)
        }
        Ok(status) => {
            error!(src_ip = %ip, exit_code = %status, "iptables завершился с ошибкой");
            None
        }
        Err(e) => {
            error!(src_ip = %ip, error = %e, "Ошибка запуска iptables (проверьте права CAP_NET_ADMIN)");
            None
        }
    }
}

fn unblock_ip_linux(ip: Ipv4Addr) {
    let status = Command::new("iptables")
        .args([
            "-D", "INPUT",
            "-s", &ip.to_string(),
            "-m", "comment", "--comment", "secure_net_ids_ban",
            "-j", "DROP",
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            info!(
                event_type = "ban_expired",
                action = "ip_unblocked",
                src_ip = %ip,
                "Истёк срок блокировки IP-адреса"
            );
        }
        Ok(_) | Err(_) => {
            warn!(src_ip = %ip, "Не удалось удалить правило iptables при истечении TTL");
        }
    }
}

fn cleanup_expired_bans(blocked_ips: &mut HashMap<Ipv4Addr, Instant>) {
    let now = Instant::now();
    blocked_ips.retain(|&ip, &mut expires_at| {
        if now >= expires_at {
            unblock_ip_linux(ip);
            false
        } else {
            true
        }
    });
}
