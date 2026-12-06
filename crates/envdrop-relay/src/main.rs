//! Phase 0 placeholder binary for the EnvDrop blind relay service.

use envdrop_core::limits::{PROTOCOL_VERSION, SESSION_TTL_SECS};
use envdrop_core::logging::init_safe_logging;

fn main() {
    init_safe_logging("info");
    tracing::info!(
        protocol_version = PROTOCOL_VERSION,
        session_ttl_secs = SESSION_TTL_SECS,
        "envdrop-relay phase 0 stub ready"
    );
}
