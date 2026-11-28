use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use ndarray::Array2;
use ort::environment::Environment;
use ort::session::{builder::GraphOptimizationLevel, Session};
use ort::value::TensorRef;
use rayon::prelude::*;

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub src_ip: Ipv4Addr,
    pub entropy: f32,
    pub tcp_window: f32,
    pub dst_port: f32,
    pub payload_len: f32,
}

pub struct AnomalyDetector {
    _env: Arc<Environment>,
    session: Mutex<Session>,
}

impl AnomalyDetector {
    pub fn new(model_path: &str) -> ort::Result<Self> {
        let env = Arc::new(
            ort::init()
                .with_name("secure-net-ids")
                .build()?
        );

        let session = Session::builder(&env)?
            .with_optimization_level(GraphOptimizationLevel::Level3)?
            .with_intra_threads(4)?
            .commit_from_file(model_path)?;

        Ok(Self {
            _env: env,
            session: Mutex::new(session),
        })
    }

    pub fn detect_anomalies(
        &self,
        packets: &[PacketInfo],
        threshold: f32,
    ) -> ort::Result<Vec<Ipv4Addr>> {
        if packets.is_empty() {
            return Ok(Vec::new());
        }

        let batch_size = packets.len();
        let num_features = 4;

        let flat_features: Vec<f32> = packets
            .par_iter()
            .flat_map(|p| {
                vec![
                    p.entropy / 8.0,
                    p.tcp_window / 65535.0,
                    p.dst_port / 65535.0,
                    (p.payload_len / 1500.0).min(1.0),
                ]
            })
            .collect();

        let input_tensor = Array2::from_shape_vec((batch_size, num_features), flat_features)
            .expect("Некорректная размерность входного тензора");

        let mut session = self.session.lock().unwrap();
        let outputs = session.run(ort::inputs![
            "input" => TensorRef::from_array_view(&input_tensor)?
        ])?;

        let predictions = outputs["output"].try_extract_array::<f32>()?;

        let mut anomalous_ips = Vec::new();
        for (i, &score) in predictions.iter().enumerate() {
            if score > threshold {
                anomalous_ips.push(packets[i].src_ip);
            }
        }

        Ok(anomalous_ips)
    }
}
