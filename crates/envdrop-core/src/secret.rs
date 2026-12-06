//! Redacted secret string and environment variable entry types.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A heap-allocated secret string that zeroizes on drop and redacts formatting output.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a string value as a redacted, zeroize-on-drop secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret slice for explicit cryptographic or export operations.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the byte length of the secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Zeroizes the secret buffer in place and clears its contents.
    pub fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A parsed environment variable entry with selection state for transfer review.
#[derive(Clone)]
pub struct SecretEntry {
    /// Environment variable key name.
    pub key: String,
    /// Redacted environment variable secret value.
    pub value: SecretString,
    /// Whether this entry is selected for transfer or export.
    pub selected: bool,
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .field("selected", &self.selected)
            .finish()
    }
}

/// Zeroizes an owned `String` in place.
pub fn zeroize_string(value: &mut String) {
    value.zeroize();
}

#[cfg(test)]
mod tests {
    use super::{SecretEntry, SecretString, zeroize_string};

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let secret = SecretString::new("super-secret-token");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), "super-secret-token");
        assert_eq!(secret.len(), "super-secret-token".len());
        assert!(!secret.is_empty());
    }

    #[test]
    fn secret_string_clear_zeroizes_contents() {
        let mut secret = SecretString::new("api_key_12345");
        secret.clear();
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);
        assert_eq!(secret.expose_secret(), "");
    }

    #[test]
    fn secret_entry_debug_redacts_value() {
        let entry = SecretEntry {
            key: String::from("DATABASE_URL"),
            value: SecretString::new("postgres://user:pass@localhost/db"),
            selected: true,
        };
        let rendered = format!("{entry:?}");
        assert!(rendered.contains("DATABASE_URL"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("postgres://"));
        assert!(!rendered.contains("pass"));
    }

    #[test]
    fn zeroize_string_clears_buffer() {
        let mut raw = String::from("sensitive_payload");
        zeroize_string(&mut raw);
        assert!(raw.is_empty());
    }
}
