//! One-time invitation code generation, normalization, and URI/shareable parsing.

use std::fmt;

use zeroize::Zeroize;

use crate::error::CoreError;
use crate::protocol::validate_session_id;
use crate::secret::{SecretString, zeroize_string};

/// Unambiguous 32-character Crockford-like alphabet (omits `0`, `1`, `I`, `O`).
const INVITE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// Number of random characters in a generated invitation passphrase (16 * 5 = 80 bits).
const GENERATED_CODE_CHARS: usize = 16;

/// Minimum normalized alphanumeric length for user-supplied invitation passphrases.
const MIN_PASSPHRASE_CHARS: usize = 8;

/// Maximum normalized alphanumeric length for user-supplied invitation passphrases.
const MAX_PASSPHRASE_CHARS: usize = 64;

/// Prefix for EnvDrop QR/deep-link invitation URIs.
const QR_URI_PREFIX: &str = "envdrop://v1?";

/// One-time session invitation pairing a relay `session_id` with a PAKE passphrase.
#[derive(Clone)]
pub struct InviteCode {
    session_id: String,
    passphrase: SecretString,
}

impl fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteCode")
            .field("session_id", &self.session_id)
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

impl InviteCode {
    /// Generates a fresh 80-bit random invitation code bound to `session_id`.
    pub fn generate(session_id: String) -> Result<Self, CoreError> {
        validate_session_id(&session_id)?;

        let mut entropy = [0u8; GENERATED_CODE_CHARS];
        if getrandom::fill(&mut entropy).is_err() {
            entropy.zeroize();
            return Err(CoreError::RandomnessUnavailable);
        }

        let mut raw_code = String::with_capacity(GENERATED_CODE_CHARS + 3);
        for (idx, byte) in entropy.iter().enumerate() {
            if idx > 0 && idx.is_multiple_of(4) {
                raw_code.push('-');
            }
            let symbol = INVITE_ALPHABET[(byte & 0x1f) as usize] as char;
            raw_code.push(symbol);
        }
        entropy.zeroize();

        Ok(Self {
            session_id,
            passphrase: SecretString::new(raw_code),
        })
    }

    /// Constructs and normalizes an invitation code from an explicit `session_id` and passphrase.
    pub fn from_parts(session_id: String, passphrase: &str) -> Result<Self, CoreError> {
        validate_session_id(&session_id)?;

        let trimmed = passphrase.trim();
        if !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == ' ')
        {
            return Err(CoreError::InvalidInvitation);
        }

        let mut normalized = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if ch.is_ascii_alphanumeric() {
                normalized.push(ch.to_ascii_uppercase());
            }
        }

        if !(MIN_PASSPHRASE_CHARS..=MAX_PASSPHRASE_CHARS).contains(&normalized.len()) {
            zeroize_string(&mut normalized);
            return Err(CoreError::InvalidInvitation);
        }

        let formatted = if normalized.len() == GENERATED_CODE_CHARS {
            let mut grouped = String::with_capacity(GENERATED_CODE_CHARS + 3);
            for (idx, ch) in normalized.chars().enumerate() {
                if idx > 0 && idx.is_multiple_of(4) {
                    grouped.push('-');
                }
                grouped.push(ch);
            }
            zeroize_string(&mut normalized);
            grouped
        } else {
            normalized
        };

        Ok(Self {
            session_id,
            passphrase: SecretString::new(formatted),
        })
    }

    /// Parses either an `envdrop://v1?sid=<id>&code=<code>` URI or `<id>.<code>` shareable string.
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInvitation);
        }

        if let Some(query) = trimmed.strip_prefix(QR_URI_PREFIX) {
            let mut sid: Option<&str> = None;
            let mut code: Option<&str> = None;

            for pair in query.split('&') {
                let (key, val) = pair.split_once('=').ok_or(CoreError::InvalidInvitation)?;
                match key {
                    "sid" if sid.is_none() => sid = Some(val),
                    "code" if code.is_none() => code = Some(val),
                    _ => return Err(CoreError::InvalidInvitation),
                }
            }

            let (Some(session_id), Some(passphrase)) = (sid, code) else {
                return Err(CoreError::InvalidInvitation);
            };
            return Self::from_parts(session_id.to_owned(), passphrase);
        }

        if trimmed.contains("://") {
            return Err(CoreError::InvalidInvitation);
        }

        let (session_id, passphrase) = trimmed
            .split_once('.')
            .ok_or(CoreError::InvalidInvitation)?;
        Self::from_parts(session_id.to_owned(), passphrase)
    }

    /// Returns the relay session identifier bound to this invitation.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Exposes the normalized invitation passphrase for PAKE initialization.
    pub fn expose_passphrase(&self) -> &str {
        self.passphrase.expose_secret()
    }

    /// Formats this invitation as a redacted-when-logged `<session_id>.<passphrase>` string.
    pub fn to_shareable_string(&self) -> SecretString {
        SecretString::new(format!(
            "{}.{}",
            self.session_id,
            self.passphrase.expose_secret()
        ))
    }

    /// Formats this invitation as a redacted-when-logged `envdrop://v1?sid=...&code=...` QR URI.
    pub fn to_qr_uri(&self) -> SecretString {
        SecretString::new(format!(
            "{QR_URI_PREFIX}sid={}&code={}",
            self.session_id,
            self.passphrase.expose_secret()
        ))
    }

    /// Zeroizes sensitive invitation material in memory and clears the session identifier.
    pub fn clear(&mut self) {
        self.passphrase.clear();
        self.session_id.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{INVITE_ALPHABET, InviteCode};
    use crate::error::CoreError;

    const VALID_SID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn generate_uses_expected_format_and_alphabet() {
        let invite = InviteCode::generate(VALID_SID.to_owned()).expect("generate invite");
        assert_eq!(invite.session_id(), VALID_SID);

        let code = invite.expose_passphrase();
        assert_eq!(code.len(), 19);

        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 4);
        for group in groups {
            assert_eq!(group.len(), 4);
            assert!(group.bytes().all(|byte| INVITE_ALPHABET.contains(&byte)));
        }
    }

    #[test]
    fn shareable_and_qr_uri_roundtrip() {
        let original = InviteCode::generate(VALID_SID.to_owned()).expect("generate invite");

        let shareable = original.to_shareable_string();
        let parsed_shareable =
            InviteCode::parse(shareable.expose_secret()).expect("parse shareable");
        assert_eq!(parsed_shareable.session_id(), original.session_id());
        assert_eq!(
            parsed_shareable.expose_passphrase(),
            original.expose_passphrase()
        );

        let qr_uri = original.to_qr_uri();
        let parsed_qr = InviteCode::parse(qr_uri.expose_secret()).expect("parse qr uri");
        assert_eq!(parsed_qr.session_id(), original.session_id());
        assert_eq!(parsed_qr.expose_passphrase(), original.expose_passphrase());
    }

    #[test]
    fn from_parts_normalizes_lowercase_spaces_and_dashless_codes() {
        let with_spaces = InviteCode::from_parts(VALID_SID.to_owned(), "  abcd efgh jklm npqr  ")
            .expect("valid 16-char code with spaces");
        assert_eq!(with_spaces.expose_passphrase(), "ABCD-EFGH-JKLM-NPQR");

        let dashless = InviteCode::from_parts(VALID_SID.to_owned(), "abcdefghjklmnpqr")
            .expect("valid dashless 16-char code");
        assert_eq!(dashless.expose_passphrase(), "ABCD-EFGH-JKLM-NPQR");

        let custom_len = InviteCode::from_parts(VALID_SID.to_owned(), "ab-cd-ef-12-34")
            .expect("valid 10-char code");
        assert_eq!(custom_len.expose_passphrase(), "ABCDEF1234");
    }

    #[test]
    fn parse_and_from_parts_reject_invalid_inputs() {
        for invalid in [
            "",
            "   ",
            "no-separator",
            "envdrop://v2?sid=0123456789abcdef0123456789abcdef&code=ABCD-EFGH-JKLM-NPQR",
            "envdrop://v1?sid=0123456789abcdef0123456789abcdef",
            "envdrop://v1?code=ABCD-EFGH-JKLM-NPQR",
            "envdrop://v1?sid=0123456789abcdef0123456789abcdef&code=ABCD-EFGH&extra=1",
            "0123456789abcdef0123456789abcdef.SHORT",
            "0123456789abcdef0123456789abcdef.BAD!CHAR-1234",
        ] {
            assert!(
                matches!(
                    InviteCode::parse(invalid),
                    Err(CoreError::InvalidInvitation)
                ),
                "expected invalid invitation for '{invalid}'"
            );
        }

        assert!(matches!(
            InviteCode::from_parts(String::from("bad-sid"), "ABCD-EFGH-JKLM-NPQR"),
            Err(CoreError::InvalidSessionId)
        ));
    }

    #[test]
    fn debug_redacts_passphrase_and_clear_zeroizes() {
        let mut invite =
            InviteCode::from_parts(VALID_SID.to_owned(), "ABCD-EFGH-JKLM-NPQR").expect("valid");
        let debug_str = format!("{invite:?}");
        assert!(debug_str.contains(VALID_SID));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("ABCD"));
        assert!(!debug_str.contains("NPQR"));

        invite.clear();
        assert!(invite.session_id().is_empty());
        assert!(invite.expose_passphrase().is_empty());
    }
}
