# secure-net-ids

Асинхронный TLS-сервер на Tokio с защитой целостности и аутентификации кадров (HMAC-SHA256 + TLS Keying Material Exporter + SeqNum + Timestamp) и система обнаружения/предотвращения вторжений (IDS/IPS) на базе ONNX Runtime (`ort`) и `pcap`.

## Быстрый старт (Linux)

1. Установите системные зависимости:
```bash
sudo apt update && sudo apt install -y libpcap-dev openssl python3-venv python3-pip build-essential
```

2. Сгенерируйте TLS-сертификаты (обязательно с SAN) и секретный ключ HMAC:
```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout certs/server_key.pem \
  -out certs/server_cert.pem \
  -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

openssl rand -hex 32 > config/secret.key
```

3. Обучите и экспортируйте ML-модель в формат ONNX:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install torch numpy onnx onnxscript
python models/train_export.py
deactivate
```

4. Соберите проект и запустите интеграционные тесты:
```bash
cargo build --release --all-targets
cargo test --test protocol_test -- --nocapture
```

5. Запуск компонентов (в разных терминалах):
- **Сервер:**
  ```bash
  SECRET_KEY_PATH=config/secret.key ./target/release/server
  ```
- **Тестовый клиент:**
  ```bash
  SECRET_KEY_PATH=config/secret.key ./target/release/client
  ```
- **IDS-сниффер (укажите ваш сетевой интерфейс вместо eth0):**
  ```bash
  WHITELIST_PATH=config/whitelist.txt sudo -E ./target/release/ids_sniffer eth0
  ```
