//! Binary entry point for the EnvDrop ephemeral blind WebSocket relay.

use envdrop_core::limits::PROTOCOL_VERSION;
use envdrop_core::logging::{init_safe_logging, install_safe_panic_hook};
use envdrop_relay::bind_and_serve;
use envdrop_relay::config::RelayConfig;

#[tokio::main]
async fn main() {
    init_safe_logging("info");
    install_safe_panic_hook();

    let config = RelayConfig::from_env();
    tracing::info!(
        bind_addr = %config.bind_addr,
        protocol_version = PROTOCOL_VERSION,
        session_ttl_secs = config.session_ttl.as_secs(),
        trust_proxy_headers = config.trust_proxy_headers,
        "starting envdrop-relay"
    );

    if let Err(err) = bind_and_serve(config).await {
        tracing::error!(error = %err, "envdrop-relay exited with error");
        std::process::exit(1);
    }
}
