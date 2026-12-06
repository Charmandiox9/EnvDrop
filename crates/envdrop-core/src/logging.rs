//! Safe logging initialization, redaction helpers, and panic-hook hardening.

use std::sync::Once;

use tracing_subscriber::EnvFilter;

static PANIC_HOOK_ONCE: Once = Once::new();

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

/// Formats a sanitized panic message containing no panic payload text or local filesystem paths.
pub fn sanitized_panic_message(location_line: Option<u32>) -> String {
    match location_line {
        Some(line) => format!(
            "EnvDrop encountered an unrecoverable internal error (panic details redacted; line {line})"
        ),
        None => String::from(
            "EnvDrop encountered an unrecoverable internal error (panic details redacted)",
        ),
    }
}

/// Installs an idempotent process panic hook that logs only redacted error metadata.
///
/// Never inspects the panic payload or logs local source file paths.
pub fn install_safe_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let line = info.location().map(|loc| loc.line());
            let msg = sanitized_panic_message(line);
            tracing::error!(panic_redacted = true, "{msg}");
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::{init_safe_logging, redact_for_log, sanitized_panic_message};

    #[test]
    fn redact_for_log_never_returns_input() {
        assert_eq!(redact_for_log("secret_value"), "[REDACTED]");
    }

    #[test]
    fn init_safe_logging_is_idempotent() {
        init_safe_logging("info");
        init_safe_logging("debug");
    }

    #[test]
    fn sanitized_panic_message_formats_with_and_without_line() {
        assert_eq!(
            sanitized_panic_message(Some(42)),
            "EnvDrop encountered an unrecoverable internal error (panic details redacted; line 42)"
        );
        assert_eq!(
            sanitized_panic_message(None),
            "EnvDrop encountered an unrecoverable internal error (panic details redacted)"
        );
    }
}
