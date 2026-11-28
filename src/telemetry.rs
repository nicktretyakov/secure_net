use std::env;
use tracing_subscriber::{fmt, EnvFilter};

pub fn init_logging(service_name: &str) {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let log_format = env::var("LOG_FORMAT").unwrap_or_else(|_| "text".to_string());

    if log_format.eq_ignore_ascii_case("json") {
        fmt()
            .with_env_filter(env_filter)
            .json()
            .with_current_span(false)
            .with_target(true)
            .init();
    } else {
        fmt()
            .with_env_filter(env_filter)
            .compact()
            .init();
    }

    tracing::info!(
        service = service_name,
        format = %log_format,
        "Система логирования инициализирована"
    );
}
