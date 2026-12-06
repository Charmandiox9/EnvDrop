//! Safe logging initialization and redaction helpers.

use tracing_subscriber::EnvFilter;

/// Initializes the global `tracing` subscriber using `ENVDROP_LOG` or `default_level`.
///
/// Subsequent calls after a subscriber has already been installed are ignored.
pub fn init_safe_logging(default_level: &str) {
    let filter =
        EnvFilter::try_from_env("ENVDROP_LOG").unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// Returns a constant redaction placeholder for sensitive values in log fields.
pub fn redact_for_log(_sensitive: &str) -> &'static str {
    "[REDACTED]"
}

#[cfg(test)]
mod tests {
    use super::{init_safe_logging, redact_for_log};

    #[test]
    fn redact_for_log_never_returns_input() {
        assert_eq!(redact_for_log("secret_value"), "[REDACTED]");
    }

    #[test]
    fn init_safe_logging_is_idempotent() {
        init_safe_logging("info");
        init_safe_logging("debug");
    }
}
