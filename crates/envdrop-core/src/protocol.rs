//! Wire protocol envelopes, session state machine types, and input validators.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::limits::{MAX_KEY_LEN, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION, SESSION_ID_BYTES};

/// Role of a participant within a peer-to-peer transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRole {
    /// Participant sharing selected environment variables.
    Sender,
    /// Participant receiving and reviewing environment variables.
    Receiver,
}

/// Lifecycle state of an EnvDrop transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// No active session.
    #[default]
    Idle,
    /// Waiting for the peer to join the relay session.
    AwaitingPeer,
    /// Executing PAKE handshake and session key derivation.
    Handshaking,
    /// Waiting for peer verification / SAS confirmation.
    AwaitingVerification,
    /// Reviewing the manifest of keys before transfer.
    ManifestReview,
    /// Waiting for explicit authorization to send or accept secrets.
    AwaitingTransferAuth,
    /// Actively transferring encrypted secret frames.
    Transferring,
    /// Transfer completed successfully.
    Completed,
    /// Session closed or terminated.
    Closed,
}

impl SessionState {
    /// Returns a concise lowercase identifier label for the session state.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::AwaitingPeer => "awaiting_peer",
            Self::Handshaking => "handshaking",
            Self::AwaitingVerification => "awaiting_verification",
            Self::ManifestReview => "manifest_review",
            Self::AwaitingTransferAuth => "awaiting_transfer_auth",
            Self::Transferring => "transferring",
            Self::Completed => "completed",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Relay wire message payload variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WirePayload {
    /// Sender requests creation of a new relay session.
    CreateSession,
    /// Relay confirms session creation with an opaque ID and TTL.
    SessionCreated { session_id: String, ttl_secs: u64 },
    /// Receiver requests to join an existing relay session.
    JoinSession { session_id: String },
    /// Relay notifies the session creator that the peer has joined.
    PeerJoined,
    /// Opaque base64-encoded PAKE handshake message.
    PakeMessage { data_b64: String },
    /// Encrypted application frame with monotonic sequence number.
    EncryptedFrame {
        seq: u64,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    /// Notification that the session has been closed.
    SessionClosed { reason: String },
    /// Protocol-level error code reported by the relay or peer.
    Error { code: String },
}

/// Top-level versioned wire envelope exchanged with the blind relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEnvelope {
    /// Wire protocol version.
    pub version: u16,
    /// Optional relay session identifier.
    pub session_id: Option<String>,
    /// Typed wire payload.
    pub payload: WirePayload,
}

/// Validates wire envelope version, raw byte length, and frame invariants.
pub fn validate_envelope(envelope: &WireEnvelope, raw_byte_len: usize) -> Result<(), CoreError> {
    if envelope.version != PROTOCOL_VERSION {
        return Err(CoreError::UnsupportedProtocolVersion {
            found: envelope.version,
            expected: PROTOCOL_VERSION,
        });
    }

    if raw_byte_len > MAX_PAYLOAD_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: raw_byte_len,
            max: MAX_PAYLOAD_BYTES,
        });
    }

    if let WirePayload::EncryptedFrame {
        seq,
        ciphertext_b64,
        ..
    } = &envelope.payload
    {
        if *seq == 0 {
            return Err(CoreError::InvalidSequenceNumber { seq: *seq });
        }

        let max_b64_len = MAX_PAYLOAD_BYTES.div_ceil(3) * 4;
        if ciphertext_b64.len() > max_b64_len {
            return Err(CoreError::PayloadTooLarge {
                size: ciphertext_b64.len(),
                max: max_b64_len,
            });
        }
    }

    Ok(())
}

/// Validates that a session identifier consists of `SESSION_ID_BYTES * 2` ASCII hex digits.
pub fn validate_session_id(session_id: &str) -> Result<(), CoreError> {
    if session_id.len() != SESSION_ID_BYTES * 2
        || !session_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CoreError::InvalidSessionId);
    }

    Ok(())
}

/// Validates an environment variable key name.
///
/// Keys must be non-empty, at most [`MAX_KEY_LEN`] bytes, begin with an ASCII
/// alphabetic character or `_`, and contain only ASCII alphanumeric characters or `_`.
pub fn validate_key_name(key: &str) -> Result<(), CoreError> {
    if key.is_empty() {
        return Err(CoreError::InvalidKeyName("key must not be empty"));
    }

    if key.len() > MAX_KEY_LEN {
        return Err(CoreError::InvalidKeyName("key exceeds maximum length"));
    }

    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err(CoreError::InvalidKeyName("key must not be empty"));
    };

    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(CoreError::InvalidKeyName(
            "key must start with an ASCII letter or '_'",
        ));
    }

    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return Err(CoreError::InvalidKeyName(
            "key must contain only ASCII alphanumeric characters or '_'",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        SessionRole, SessionState, WireEnvelope, WirePayload, validate_envelope, validate_key_name,
        validate_session_id,
    };
    use crate::error::CoreError;
    use crate::limits::{MAX_KEY_LEN, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION, SESSION_ID_BYTES};

    #[test]
    fn wire_envelope_serde_roundtrip() {
        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(String::from("sess-123")),
            payload: WirePayload::EncryptedFrame {
                seq: 1,
                nonce_b64: String::from("bm9uY2U="),
                ciphertext_b64: String::from("Y2lwaGVydGV4dA=="),
            },
        };

        let json = serde_json::to_string(&envelope).expect("serialize envelope");
        let decoded: WireEnvelope = serde_json::from_str(&json).expect("deserialize envelope");
        assert_eq!(decoded, envelope);
        assert!(validate_envelope(&decoded, json.len()).is_ok());
    }

    #[test]
    fn validate_envelope_rejects_wrong_version() {
        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION + 1,
            session_id: None,
            payload: WirePayload::CreateSession,
        };

        let err = validate_envelope(&envelope, 32).expect_err("must reject wrong version");
        assert!(matches!(
            err,
            CoreError::UnsupportedProtocolVersion { found, expected }
                if found == PROTOCOL_VERSION + 1 && expected == PROTOCOL_VERSION
        ));
    }

    #[test]
    fn validate_envelope_rejects_oversized_payload() {
        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(String::from("s1")),
            payload: WirePayload::PeerJoined,
        };

        let err =
            validate_envelope(&envelope, MAX_PAYLOAD_BYTES + 1).expect_err("must reject large");
        assert!(matches!(
            err,
            CoreError::PayloadTooLarge { size, max }
                if size == MAX_PAYLOAD_BYTES + 1 && max == MAX_PAYLOAD_BYTES
        ));
    }

    #[test]
    fn validate_envelope_rejects_zero_sequence_number() {
        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(String::from("s1")),
            payload: WirePayload::EncryptedFrame {
                seq: 0,
                nonce_b64: String::from("AA=="),
                ciphertext_b64: String::from("AA=="),
            },
        };

        let err = validate_envelope(&envelope, 64).expect_err("must reject seq 0");
        assert!(matches!(err, CoreError::InvalidSequenceNumber { seq: 0 }));
    }

    #[test]
    fn validate_envelope_rejects_oversized_ciphertext_b64() {
        let max_b64 = MAX_PAYLOAD_BYTES.div_ceil(3) * 4;
        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(String::from("s1")),
            payload: WirePayload::EncryptedFrame {
                seq: 1,
                nonce_b64: String::from("AA=="),
                ciphertext_b64: "A".repeat(max_b64 + 1),
            },
        };

        let err = validate_envelope(&envelope, 128).expect_err("must reject oversized ciphertext");
        assert!(matches!(err, CoreError::PayloadTooLarge { .. }));
    }

    #[test]
    fn validate_key_name_accepts_valid_and_rejects_invalid() {
        assert!(validate_key_name("DATABASE_URL").is_ok());
        assert!(validate_key_name("_PRIVATE_1").is_ok());
        assert!(validate_key_name("A").is_ok());

        let max_key = "K".repeat(MAX_KEY_LEN);
        assert!(validate_key_name(&max_key).is_ok());

        let too_long = "K".repeat(MAX_KEY_LEN + 1);
        assert!(matches!(
            validate_key_name(&too_long),
            Err(CoreError::InvalidKeyName(_))
        ));

        for invalid in ["", "1INVALID", "BAD-KEY", "BAD.KEY", "SPACE KEY", "CLAVE_Ñ"] {
            assert!(
                matches!(
                    validate_key_name(invalid),
                    Err(CoreError::InvalidKeyName(_))
                ),
                "expected key '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn session_state_labels_and_role_serde() {
        assert_eq!(SessionState::default(), SessionState::Idle);
        assert_eq!(SessionState::Idle.label(), "idle");
        assert_eq!(SessionState::AwaitingPeer.to_string(), "awaiting_peer");
        assert_eq!(
            serde_json::to_string(&SessionRole::Sender).expect("serialize role"),
            "\"sender\""
        );
    }

    #[test]
    fn validate_session_id_accepts_32_hex_and_rejects_invalid() {
        let valid_lower = "0123456789abcdef0123456789abcdef";
        let valid_upper = "0123456789ABCDEF0123456789ABCDEF";
        assert_eq!(valid_lower.len(), SESSION_ID_BYTES * 2);
        assert!(validate_session_id(valid_lower).is_ok());
        assert!(validate_session_id(valid_upper).is_ok());

        for invalid in [
            "",
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "01234567-89ab-cdef-0123-456789abcdef",
        ] {
            assert!(
                matches!(
                    validate_session_id(invalid),
                    Err(CoreError::InvalidSessionId)
                ),
                "expected session id '{invalid}' to be rejected"
            );
        }
    }
}
