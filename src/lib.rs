pub mod crypto;
pub mod ml_detector;
pub mod telemetry;

pub const HMAC_TAG_LEN: usize = 32;
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-secure-net-ids-hmac-v1";
