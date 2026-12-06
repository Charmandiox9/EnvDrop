//! End-to-end cryptographic handshake (SPAKE2), HKDF-SHA256 key derivation, SAS, and XChaCha20-Poly1305 framing.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;
use crate::limits::{MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
use crate::protocol::{SessionRole, WireEnvelope, WirePayload, validate_session_id};

/// HKDF domain separation label for the sender-to-receiver AEAD key.
pub const HKDF_INFO_TX_SENDER: &[u8] = b"envdrop-v1-tx-sender";

/// HKDF domain separation label for the receiver-to-sender AEAD key.
pub const HKDF_INFO_TX_RECEIVER: &[u8] = b"envdrop-v1-tx-receiver";

/// HKDF domain separation label for the Short Authentication String (SAS) material.
pub const HKDF_INFO_SAS: &[u8] = b"envdrop-v1-sas";

/// Fixed payload encrypted as frame `seq = 1` for explicit key confirmation.
pub const KEY_CONFIRM_PAYLOAD: &[u8] = b"envdrop-v1-key-confirm";

/// Nonce length in bytes for XChaCha20-Poly1305 frames.
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Symmetric AEAD key length in bytes.
pub const AEAD_KEY_LEN: usize = 32;

/// Maximum accepted inbound SPAKE2 message length in bytes.
const MAX_PAKE_MSG_LEN: usize = 128;

/// Poly1305 authentication tag length in bytes.
const AEAD_TAG_LEN: usize = 16;

/// Direction tag included in AEAD associated data for Sender -> Receiver frames.
const DIRECTION_SENDER_TO_RECEIVER: u8 = 0x01;

/// Direction tag included in AEAD associated data for Receiver -> Sender frames.
const DIRECTION_RECEIVER_TO_SENDER: u8 = 0x02;

/// 256-entry unambiguous wordlist for 3-word SAS visual verification.
const SAS_WORDLIST: [&str; 256] = [
    "acorn", "anchor", "apple", "apron", "arbor", "arrow", "aspen", "atlas", "audio", "autumn",
    "badge", "baker", "bamboo", "banjo", "barge", "barley", "barrel", "basalt", "basket", "beacon",
    "beaver", "bellow", "berry", "birch", "bison", "blanket", "blossom", "boulder", "bracket",
    "branch", "brass", "breeze", "brick", "bridge", "bristle", "bronze", "brook", "bucket",
    "buckle", "budget", "buffalo", "bullet", "bundle", "burden", "butter", "button", "cabin",
    "cactus", "canyon", "canvas", "carbon", "cargo", "carpet", "carrot", "castle", "cedar",
    "cellar", "center", "chalk", "channel", "chapel", "charger", "cherry", "chess", "chime",
    "chimney", "chisel", "cinder", "circle", "citrus", "clam", "clarinet", "classic", "clay",
    "cliff", "climate", "clock", "closet", "cloud", "clover", "cobalt", "cobble", "coffee",
    "collar", "column", "comet", "compass", "copper", "coral", "corner", "cotton", "cougar",
    "counter", "cradle", "craft", "crater", "crayon", "creek", "cricket", "crimson", "crystal",
    "cupboard", "curtain", "cushion", "cycle", "cypress", "dagger", "daisy", "dancer", "dawn",
    "delta", "denim", "desert", "dial", "diamond", "diesel", "dinner", "dolphin", "domino",
    "donkey", "dragon", "drawer", "drift", "drum", "dune", "eagle", "earth", "easel", "echo",
    "eclipse", "elbow", "elder", "elm", "ember", "emerald", "engine", "epoch", "equinox", "ermine",
    "falcon", "fathom", "feather", "fender", "fern", "ferry", "fiber", "field", "figure", "filter",
    "finch", "fjord", "flame", "flannel", "flask", "flint", "flower", "flute", "focus", "forest",
    "forge", "fossil", "fountain", "fox", "frame", "frost", "funnel", "galaxy", "galley", "garden",
    "garnet", "gazelle", "geyser", "ginger", "glacier", "glass", "globe", "glove", "granite",
    "grape", "gravel", "gravity", "griddle", "griffin", "groove", "guitar", "gull", "hammer",
    "harbor", "harvest", "haven", "hawk", "hazel", "hearth", "heather", "helmet", "heron",
    "hickory", "horizon", "hornet", "hotel", "hound", "huddle", "hunter", "icicle", "indigo",
    "inkwell", "inlet", "iron", "island", "ivory", "jacket", "jade", "jaguar", "jasmine",
    "javelin", "jasper", "jelly", "juniper", "kayak", "kettle", "kestrel", "keyhole", "kiln",
    "kite", "knight", "koala", "ladder", "lagoon", "lantern", "larch", "laser", "lathe", "laurel",
    "lava", "lemon", "leopard", "level", "lever", "lichen", "lilac", "linden", "linen", "lizard",
    "lobster", "locket", "locust", "lodge", "lotus", "lumber", "lunar", "magnet", "magpie",
    "mahogany", "mallet", "mango", "maple",
];

/// Short Authentication String (SAS) derived from the shared PAKE secret for MITM verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasCode {
    digits: String,
    words: [&'static str; 3],
}

impl SasCode {
    fn from_bytes(sas: &[u8; 16]) -> Self {
        let num = u32::from_be_bytes([sas[0], sas[1], sas[2], sas[3]]) % 1_000_000;
        let digits = format!("{:03}-{:03}", num / 1000, num % 1000);
        let words = [
            SAS_WORDLIST[sas[4] as usize],
            SAS_WORDLIST[sas[5] as usize],
            SAS_WORDLIST[sas[6] as usize],
        ];
        Self { digits, words }
    }

    /// Returns the 6-digit grouped verification code (`"123-456"`).
    pub fn digits(&self) -> &str {
        &self.digits
    }

    /// Returns the 3-word verification sequence.
    pub fn words(&self) -> [&'static str; 3] {
        self.words
    }

    /// Returns the combined numeric and word SAS representation for user display.
    pub fn display_combined(&self) -> String {
        format!(
            "{} · {}-{}-{}",
            self.digits, self.words[0], self.words[1], self.words[2]
        )
    }
}

impl fmt::Display for SasCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_combined())
    }
}

/// Rate-limiting guard enforcing [`MAX_PAKE_ATTEMPTS`] failed PAKE attempts per session.
#[derive(Debug, Clone)]
pub struct PakeAttemptGuard {
    max_attempts: u8,
    failed_attempts: u8,
}

impl PakeAttemptGuard {
    /// Creates a new attempt guard allowing up to `max_attempts` failures before locking.
    pub fn new(max_attempts: u8) -> Self {
        Self {
            max_attempts,
            failed_attempts: 0,
        }
    }

    /// Returns the number of failed PAKE attempts recorded so far.
    pub fn failed_attempts(&self) -> u8 {
        self.failed_attempts
    }

    /// Returns the number of remaining attempts before lockout.
    pub fn remaining_attempts(&self) -> u8 {
        self.max_attempts.saturating_sub(self.failed_attempts)
    }

    /// Returns `true` when the failure count has reached or exceeded `max_attempts`.
    pub fn is_locked(&self) -> bool {
        self.failed_attempts >= self.max_attempts
    }

    /// Records a failed PAKE attempt and returns [`CoreError::PakeAttemptsExceeded`] once locked.
    pub fn record_failure(&mut self) -> Result<(), CoreError> {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= self.max_attempts {
            return Err(CoreError::PakeAttemptsExceeded {
                max: self.max_attempts,
            });
        }
        Ok(())
    }

    /// Resets the recorded failure counter back to zero.
    pub fn reset(&mut self) {
        self.failed_attempts = 0;
    }
}

impl Default for PakeAttemptGuard {
    fn default() -> Self {
        Self::new(MAX_PAKE_ATTEMPTS)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct KeyBytes([u8; AEAD_KEY_LEN]);

/// In-progress SPAKE2 (Ed25519) key exchange state bound to a session role and ID.
pub struct PakeHandshake {
    role: SessionRole,
    session_id: String,
    state: Spake2<Ed25519Group>,
}

impl fmt::Debug for PakeHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PakeHandshake")
            .field("role", &self.role)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl PakeHandshake {
    /// Starts a SPAKE2 handshake for `role` using the session ID and invitation passphrase.
    pub fn start(
        role: SessionRole,
        session_id: String,
        passphrase: &str,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        validate_session_id(&session_id)?;
        if passphrase.trim().is_empty() {
            return Err(CoreError::InvalidInvitation);
        }

        let id_a = Identity::new(format!("envdrop-v1-sender:{session_id}").as_bytes());
        let id_b = Identity::new(format!("envdrop-v1-receiver:{session_id}").as_bytes());
        let password = Password::new(passphrase.as_bytes());

        let (state, outbound_msg) = match role {
            SessionRole::Sender => Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b),
            SessionRole::Receiver => Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b),
        };

        Ok((
            Self {
                role,
                session_id,
                state,
            },
            outbound_msg,
        ))
    }

    /// Completes the SPAKE2 handshake with `peer_msg` and derives directional AEAD keys and SAS.
    pub fn finish(self, peer_msg: &[u8]) -> Result<SecureChannel, CoreError> {
        if peer_msg.is_empty() || peer_msg.len() > MAX_PAKE_MSG_LEN {
            return Err(CoreError::PakeFailed);
        }

        let mut shared_secret = self
            .state
            .finish(peer_msg)
            .map_err(|_| CoreError::PakeFailed)?;

        let hkdf = Hkdf::<Sha256>::new(Some(self.session_id.as_bytes()), &shared_secret);
        shared_secret.zeroize();

        let mut tx_sender = KeyBytes([0u8; AEAD_KEY_LEN]);
        let mut tx_receiver = KeyBytes([0u8; AEAD_KEY_LEN]);
        let mut sas_bytes = [0u8; 16];

        if hkdf.expand(HKDF_INFO_TX_SENDER, &mut tx_sender.0).is_err()
            || hkdf
                .expand(HKDF_INFO_TX_RECEIVER, &mut tx_receiver.0)
                .is_err()
            || hkdf.expand(HKDF_INFO_SAS, &mut sas_bytes).is_err()
        {
            sas_bytes.zeroize();
            return Err(CoreError::KeyDerivationFailed);
        }

        let (tx_key, rx_key) = match self.role {
            SessionRole::Sender => (tx_sender, tx_receiver),
            SessionRole::Receiver => (tx_receiver, tx_sender),
        };

        let sas = SasCode::from_bytes(&sas_bytes);
        sas_bytes.zeroize();

        Ok(SecureChannel {
            role: self.role,
            session_id: self.session_id,
            tx_key,
            rx_key,
            sas,
            next_tx_seq: 1,
            last_rx_seq: 0,
            closed: false,
        })
    }
}

/// Authenticated and replay-protected bidirectional E2EE channel using XChaCha20-Poly1305.
pub struct SecureChannel {
    role: SessionRole,
    session_id: String,
    tx_key: KeyBytes,
    rx_key: KeyBytes,
    sas: SasCode,
    next_tx_seq: u64,
    last_rx_seq: u64,
    closed: bool,
}

impl fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureChannel")
            .field("role", &self.role)
            .field("next_tx_seq", &self.next_tx_seq)
            .field("last_rx_seq", &self.last_rx_seq)
            .field("closed", &self.closed)
            .finish()
    }
}

impl SecureChannel {
    /// Returns the derived Short Authentication String for visual MITM confirmation.
    pub fn sas(&self) -> &SasCode {
        &self.sas
    }

    /// Returns the relay session ID bound to this secure channel.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the local participant's session role.
    pub fn role(&self) -> SessionRole {
        self.role
    }

    /// Returns `true` once the channel has been closed and its keys zeroized.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Encrypts `plaintext` into a sequenced, AAD-bound `WireEnvelope`.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<WireEnvelope, CoreError> {
        if self.closed {
            return Err(CoreError::EncryptionFailed);
        }

        if self.next_tx_seq == u64::MAX {
            return Err(CoreError::SequenceExhausted);
        }

        let seq = self.next_tx_seq;
        let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
        if getrandom::fill(&mut nonce_bytes).is_err() {
            nonce_bytes.zeroize();
            return Err(CoreError::RandomnessUnavailable);
        }

        let aad = build_aad(&self.session_id, seq, tx_direction(self.role));
        let mut key = Key::from(self.tx_key.0);
        let cipher = XChaCha20Poly1305::new(&key);
        key.zeroize();

        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::EncryptionFailed)?;

        let nonce_b64 = BASE64_STANDARD.encode(nonce_bytes);
        nonce_bytes.zeroize();
        let ciphertext_b64 = BASE64_STANDARD.encode(&ciphertext);

        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(self.session_id.clone()),
            payload: WirePayload::EncryptedFrame {
                seq,
                nonce_b64,
                ciphertext_b64,
            },
        };

        let serialized_len = serde_json::to_vec(&envelope)
            .map_err(|_| CoreError::EncryptionFailed)?
            .len();
        if serialized_len > MAX_PAYLOAD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                size: serialized_len,
                max: MAX_PAYLOAD_BYTES,
            });
        }

        self.next_tx_seq += 1;
        Ok(envelope)
    }

    /// Verifies, authenticates, and decrypts an incoming [`WireEnvelope`], enforcing strict anti-replay ordering.
    pub fn decrypt_frame(&mut self, envelope: &WireEnvelope) -> Result<Vec<u8>, CoreError> {
        if self.closed {
            return Err(CoreError::AuthenticationFailed);
        }

        if envelope.version != PROTOCOL_VERSION {
            return Err(CoreError::UnsupportedProtocolVersion {
                found: envelope.version,
                expected: PROTOCOL_VERSION,
            });
        }

        if envelope.session_id.as_deref() != Some(self.session_id.as_str()) {
            return Err(CoreError::AuthenticationFailed);
        }

        let WirePayload::EncryptedFrame {
            seq,
            nonce_b64,
            ciphertext_b64,
        } = &envelope.payload
        else {
            return Err(CoreError::InvalidFrameEncoding);
        };

        if *seq == 0 {
            return Err(CoreError::InvalidSequenceNumber { seq: 0 });
        }

        if *seq <= self.last_rx_seq {
            return Err(CoreError::ReplayDetected {
                received: *seq,
                last_accepted: self.last_rx_seq,
            });
        }

        let nonce_bytes = BASE64_STANDARD
            .decode(nonce_b64)
            .map_err(|_| CoreError::InvalidFrameEncoding)?;
        if nonce_bytes.len() != XCHACHA_NONCE_LEN {
            return Err(CoreError::InvalidFrameEncoding);
        }

        let ciphertext = BASE64_STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| CoreError::InvalidFrameEncoding)?;
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(CoreError::InvalidFrameEncoding);
        }

        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| CoreError::InvalidFrameEncoding)?;
        let aad = build_aad(&self.session_id, *seq, rx_direction(self.role));

        let mut key = Key::from(self.rx_key.0);
        let cipher = XChaCha20Poly1305::new(&key);
        key.zeroize();

        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::AuthenticationFailed)?;

        self.last_rx_seq = *seq;
        Ok(plaintext)
    }

    /// Encrypts the explicit key-confirmation frame (`seq = 1`).
    pub fn encrypt_key_confirm(&mut self) -> Result<WireEnvelope, CoreError> {
        self.encrypt_frame(KEY_CONFIRM_PAYLOAD)
    }

    /// Decrypts and constant-time verifies the peer's initial key-confirmation frame (`seq = 1`).
    pub fn verify_key_confirm(&mut self, envelope: &WireEnvelope) -> Result<(), CoreError> {
        if !matches!(envelope.payload, WirePayload::EncryptedFrame { seq: 1, .. }) {
            return Err(CoreError::AuthenticationFailed);
        }

        let mut decrypted = self.decrypt_frame(envelope)?;
        let matched = constant_time_eq(&decrypted, KEY_CONFIRM_PAYLOAD);
        decrypted.zeroize();

        if matched {
            Ok(())
        } else {
            Err(CoreError::AuthenticationFailed)
        }
    }

    /// Closes the secure channel and zeroizes directional encryption keys in memory.
    pub fn close(&mut self) {
        self.closed = true;
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

fn tx_direction(role: SessionRole) -> u8 {
    match role {
        SessionRole::Sender => DIRECTION_SENDER_TO_RECEIVER,
        SessionRole::Receiver => DIRECTION_RECEIVER_TO_SENDER,
    }
}

fn rx_direction(role: SessionRole) -> u8 {
    match role {
        SessionRole::Sender => DIRECTION_RECEIVER_TO_SENDER,
        SessionRole::Receiver => DIRECTION_SENDER_TO_RECEIVER,
    }
}

fn build_aad(session_id: &str, seq: u64, direction: u8) -> Vec<u8> {
    let sid_bytes = session_id.as_bytes();
    let sid_len = u16::try_from(sid_bytes.len()).unwrap_or(u16::MAX);
    let mut aad = Vec::with_capacity(2 + 2 + sid_bytes.len() + 8 + 1);
    aad.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    aad.extend_from_slice(&sid_len.to_be_bytes());
    aad.extend_from_slice(sid_bytes);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(direction);
    aad
}

fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    use super::{PakeAttemptGuard, PakeHandshake, SAS_WORDLIST, SecureChannel};
    use crate::error::CoreError;
    use crate::limits::{MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
    use crate::protocol::{SessionRole, WireEnvelope, WirePayload};

    const SID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_SID: &str = "fedcba9876543210fedcba9876543210";

    fn establish_pair(passphrase_tx: &str, passphrase_rx: &str) -> (SecureChannel, SecureChannel) {
        let (tx_pake, tx_msg) =
            PakeHandshake::start(SessionRole::Sender, SID.to_owned(), passphrase_tx)
                .expect("start sender pake");
        let (rx_pake, rx_msg) =
            PakeHandshake::start(SessionRole::Receiver, SID.to_owned(), passphrase_rx)
                .expect("start receiver pake");

        let tx_channel = tx_pake.finish(&rx_msg).expect("finish sender pake");
        let rx_channel = rx_pake.finish(&tx_msg).expect("finish receiver pake");
        (tx_channel, rx_channel)
    }

    #[test]
    fn sas_wordlist_has_256_unique_entries() {
        let unique: HashSet<&str> = SAS_WORDLIST.into_iter().collect();
        assert_eq!(unique.len(), 256);
        assert!(
            SAS_WORDLIST
                .iter()
                .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
        );
    }

    #[test]
    fn spake2_sas_key_confirm_and_bidirectional_frames_succeed() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");

        assert_eq!(tx.sas(), rx.sas());
        assert_eq!(tx.sas().digits().len(), 7);
        assert_eq!(tx.sas().words().len(), 3);
        assert_eq!(tx.sas().to_string(), tx.sas().display_combined());

        let tx_confirm = tx.encrypt_key_confirm().expect("tx key confirm");
        let rx_confirm = rx.encrypt_key_confirm().expect("rx key confirm");
        rx.verify_key_confirm(&tx_confirm)
            .expect("rx verifies tx key confirm");
        tx.verify_key_confirm(&rx_confirm)
            .expect("tx verifies rx key confirm");

        let msg_1 = tx
            .encrypt_frame(b"API_KEY=secret-1")
            .expect("encrypt msg 1");
        let msg_2 = rx.encrypt_frame(b"ACK_READY").expect("encrypt reverse msg");

        assert_eq!(
            rx.decrypt_frame(&msg_1).expect("decrypt msg 1"),
            b"API_KEY=secret-1"
        );
        assert_eq!(
            tx.decrypt_frame(&msg_2).expect("decrypt reverse msg"),
            b"ACK_READY"
        );
    }

    #[test]
    fn wrong_passphrase_fails_key_confirm_and_differs_in_sas() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "WXYZ-2345-6789-ABCD");
        assert_ne!(tx.sas(), rx.sas());

        let tx_confirm = tx.encrypt_key_confirm().expect("tx key confirm");
        assert!(matches!(
            rx.verify_key_confirm(&tx_confirm),
            Err(CoreError::AuthenticationFailed)
        ));
    }

    #[test]
    fn tampered_ciphertext_nonce_seq_and_session_id_are_rejected() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");
        let tx_confirm = tx.encrypt_key_confirm().expect("tx key confirm");
        rx.verify_key_confirm(&tx_confirm)
            .expect("verify key confirm");

        let valid = tx.encrypt_frame(b"SECRET=value").expect("encrypt valid");

        // Tampered ciphertext byte.
        let mut bad_ct = valid.clone();
        if let WirePayload::EncryptedFrame { ciphertext_b64, .. } = &mut bad_ct.payload {
            let mut bytes = BASE64_STANDARD
                .decode(&*ciphertext_b64)
                .expect("decode b64");
            bytes[0] ^= 0xff;
            *ciphertext_b64 = BASE64_STANDARD.encode(bytes);
        }
        assert!(matches!(
            rx.decrypt_frame(&bad_ct),
            Err(CoreError::AuthenticationFailed)
        ));

        // Tampered nonce byte.
        let mut bad_nonce = valid.clone();
        if let WirePayload::EncryptedFrame { nonce_b64, .. } = &mut bad_nonce.payload {
            let mut bytes = BASE64_STANDARD.decode(&*nonce_b64).expect("decode nonce");
            bytes[0] ^= 0x01;
            *nonce_b64 = BASE64_STANDARD.encode(bytes);
        }
        assert!(matches!(
            rx.decrypt_frame(&bad_nonce),
            Err(CoreError::AuthenticationFailed)
        ));

        // Tampered sequence number (authenticated via AAD).
        let mut bad_seq = valid.clone();
        if let WirePayload::EncryptedFrame { seq, .. } = &mut bad_seq.payload {
            *seq = 99;
        }
        assert!(matches!(
            rx.decrypt_frame(&bad_seq),
            Err(CoreError::AuthenticationFailed)
        ));

        // Tampered session ID.
        let mut bad_sid = valid.clone();
        bad_sid.session_id = Some(OTHER_SID.to_owned());
        assert!(matches!(
            rx.decrypt_frame(&bad_sid),
            Err(CoreError::AuthenticationFailed)
        ));

        // None of the rejected attempts should have advanced `last_rx_seq`, so the genuine frame still succeeds.
        assert_eq!(
            rx.decrypt_frame(&valid).expect("genuine frame succeeds"),
            b"SECRET=value"
        );
    }

    #[test]
    fn replay_out_of_order_and_cross_direction_reflection_rejected() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");
        let tx_confirm = tx.encrypt_key_confirm().expect("tx key confirm");
        rx.verify_key_confirm(&tx_confirm)
            .expect("verify key confirm");

        // Frame 2 and Frame 3 sent; decrypt Frame 3 first, then Frame 2 is rejected as out-of-order.
        let frame_2 = tx.encrypt_frame(b"TWO").expect("encrypt 2");
        let frame_3 = tx.encrypt_frame(b"THREE").expect("encrypt 3");
        assert_eq!(rx.decrypt_frame(&frame_3).expect("decrypt 3"), b"THREE");

        assert!(matches!(
            rx.decrypt_frame(&frame_3),
            Err(CoreError::ReplayDetected {
                received: 3,
                last_accepted: 3
            })
        ));
        assert!(matches!(
            rx.decrypt_frame(&frame_2),
            Err(CoreError::ReplayDetected {
                received: 2,
                last_accepted: 3
            })
        ));

        // Cross-direction reflection: sender cannot decrypt its own outbound frame.
        let sender_frame = tx.encrypt_frame(b"PAYLOAD").expect("encrypt");
        assert!(matches!(
            tx.decrypt_frame(&sender_frame),
            Err(CoreError::AuthenticationFailed)
        ));

        // Zero sequence number is rejected.
        let zero_seq = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(SID.to_owned()),
            payload: WirePayload::EncryptedFrame {
                seq: 0,
                nonce_b64: BASE64_STANDARD.encode([0u8; 24]),
                ciphertext_b64: BASE64_STANDARD.encode([0u8; 16]),
            },
        };
        assert!(matches!(
            rx.decrypt_frame(&zero_seq),
            Err(CoreError::InvalidSequenceNumber { seq: 0 })
        ));
    }

    #[test]
    fn pake_attempt_guard_enforces_lockout() {
        let mut guard = PakeAttemptGuard::default();
        assert_eq!(guard.remaining_attempts(), MAX_PAKE_ATTEMPTS);
        assert!(!guard.is_locked());

        for expected_failed in 1..MAX_PAKE_ATTEMPTS {
            assert!(guard.record_failure().is_ok());
            assert_eq!(guard.failed_attempts(), expected_failed);
            assert!(!guard.is_locked());
        }

        let err = guard
            .record_failure()
            .expect_err("5th failure locks the guard");
        assert!(matches!(
            err,
            CoreError::PakeAttemptsExceeded {
                max: MAX_PAKE_ATTEMPTS
            }
        ));
        assert!(guard.is_locked());
        assert_eq!(guard.remaining_attempts(), 0);

        guard.reset();
        assert_eq!(guard.failed_attempts(), 0);
        assert!(!guard.is_locked());
    }

    #[test]
    fn close_zeroizes_and_rejects_further_crypto_operations() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");
        let frame = tx
            .encrypt_frame(b"before-close")
            .expect("encrypt before close");

        tx.close();
        assert!(tx.is_closed());
        assert!(matches!(
            tx.encrypt_frame(b"after-close"),
            Err(CoreError::EncryptionFailed)
        ));

        rx.close();
        assert!(rx.is_closed());
        assert!(matches!(
            rx.decrypt_frame(&frame),
            Err(CoreError::AuthenticationFailed)
        ));
    }

    #[test]
    fn debug_impls_never_expose_keys_or_passphrases() {
        let (pake, _) =
            PakeHandshake::start(SessionRole::Sender, SID.to_owned(), "SECRET-PASS-9999")
                .expect("start pake");
        let pake_dbg = format!("{pake:?}");
        assert!(pake_dbg.contains(SID));
        assert!(!pake_dbg.contains("SECRET-PASS"));

        let (tx, _) = establish_pair("SECRET-PASS-9999", "SECRET-PASS-9999");
        let chan_dbg = format!("{tx:?}");
        assert!(chan_dbg.contains("SecureChannel"));
        assert!(chan_dbg.contains("next_tx_seq"));
        assert!(!chan_dbg.contains("tx_key"));
        assert!(!chan_dbg.contains("rx_key"));
        assert!(!chan_dbg.contains("SECRET-PASS"));
    }

    #[test]
    fn oversized_plaintext_rejected_without_advancing_tx_seq() {
        let (mut tx, mut rx) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");
        let huge = vec![b'A'; MAX_PAYLOAD_BYTES];
        assert!(matches!(
            tx.encrypt_frame(&huge),
            Err(CoreError::PayloadTooLarge { .. })
        ));

        // Because the oversized frame did not advance next_tx_seq, key confirm (seq = 1) still works.
        let confirm = tx.encrypt_key_confirm().expect("key confirm seq 1");
        rx.verify_key_confirm(&confirm)
            .expect("verify key confirm at seq 1");
    }

    #[test]
    fn sequence_exhaustion_is_rejected() {
        let (mut tx, _) = establish_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");
        tx.next_tx_seq = u64::MAX;
        assert!(matches!(
            tx.encrypt_frame(b"overflow"),
            Err(CoreError::SequenceExhausted)
        ));
    }
}
