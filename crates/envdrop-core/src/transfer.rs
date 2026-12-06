//! Encrypted inner transfer message types, validation, and zeroizing codecs.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::error::CoreError;
use crate::limits::{MAX_PAYLOAD_BYTES, MAX_VALUE_LEN, MAX_VARIABLES};
use crate::package::TransferPackage;
use crate::protocol::validate_key_name;
use crate::secret::{SecretEntry, SecretString};

/// A single key/secret-value pair transmitted inside an encrypted transfer bundle.
#[derive(Clone)]
pub struct TransferItem {
    /// Environment variable key name.
    pub key: String,
    /// Zeroize-on-drop environment variable secret value.
    pub value: SecretString,
}

impl fmt::Debug for TransferItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferItem")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl Drop for TransferItem {
    fn drop(&mut self) {
        self.value.clear();
    }
}

impl TransferItem {
    /// Constructs a [`TransferItem`] from a [`SecretEntry`].
    pub fn from_secret_entry(entry: &SecretEntry) -> Self {
        Self {
            key: entry.key.clone(),
            value: entry.value.clone(),
        }
    }

    /// Converts this item into a selected [`SecretEntry`], zeroizing any leftover slot on drop.
    pub fn into_secret_entry(mut self) -> SecretEntry {
        SecretEntry {
            key: std::mem::take(&mut self.key),
            value: std::mem::take(&mut self.value),
            selected: true,
        }
    }
}

/// Application-layer messages exchanged exclusively inside E2EE `EncryptedFrame` payloads.
#[derive(Clone)]
pub enum InnerTransferMessage {
    /// Sender shares only the selected key names (no secret values) for pre-transfer review.
    Manifest {
        /// Ordered list of environment variable key names to be transferred.
        keys: Vec<String>,
    },
    /// Receiver explicitly authorizes transfer after reviewing the manifest and target path.
    ReceiverApproved,
    /// Sender transmits the authorized environment variable keys and secret values.
    TransferBundle {
        /// Ordered list of key/value pairs matching the approved manifest.
        entries: Vec<TransferItem>,
    },
    /// Receiver confirms that the transferred variables were persisted safely to disk.
    TransferAck {
        /// Number of variables applied to the destination file.
        applied_count: usize,
    },
}

impl fmt::Debug for InnerTransferMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest { keys } => f.debug_struct("Manifest").field("keys", keys).finish(),
            Self::ReceiverApproved => f.write_str("ReceiverApproved"),
            Self::TransferBundle { entries } => {
                let keys: Vec<&str> = entries.iter().map(|entry| entry.key.as_str()).collect();
                f.debug_struct("TransferBundle")
                    .field("entry_count", &entries.len())
                    .field("keys", &keys)
                    .finish()
            }
            Self::TransferAck { applied_count } => f
                .debug_struct("TransferAck")
                .field("applied_count", applied_count)
                .finish(),
        }
    }
}

impl InnerTransferMessage {
    /// Zeroizes all secret values contained in a [`Self::TransferBundle`] and clears entries.
    pub fn clear(&mut self) {
        if let Self::TransferBundle { entries } = self {
            for entry in entries.iter_mut() {
                entry.value.clear();
            }
            entries.clear();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireTransferItem {
    key: String,
    value: String,
}

impl Drop for WireTransferItem {
    fn drop(&mut self) {
        self.key.zeroize();
        self.value.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireTransferMessage {
    Manifest { keys: Vec<String> },
    ReceiverApproved,
    TransferBundle { entries: Vec<WireTransferItem> },
    TransferAck { applied_count: usize },
}

/// Validates and serializes an [`InnerTransferMessage`] into bounded UTF-8 JSON bytes.
pub fn encode_transfer_message(msg: &InnerTransferMessage) -> Result<Vec<u8>, CoreError> {
    let mut wire = match msg {
        InnerTransferMessage::Manifest { keys } => {
            validate_manifest_keys(keys)?;
            WireTransferMessage::Manifest { keys: keys.clone() }
        }
        InnerTransferMessage::ReceiverApproved => WireTransferMessage::ReceiverApproved,
        InnerTransferMessage::TransferBundle { entries } => {
            validate_bundle_items(entries)?;
            let wire_entries = entries
                .iter()
                .map(|entry| WireTransferItem {
                    key: entry.key.clone(),
                    value: entry.value.expose_secret().to_owned(),
                })
                .collect();
            WireTransferMessage::TransferBundle {
                entries: wire_entries,
            }
        }
        InnerTransferMessage::TransferAck { applied_count } => {
            if *applied_count > MAX_VARIABLES {
                return Err(CoreError::TooManyVariables {
                    count: *applied_count,
                    max: MAX_VARIABLES,
                });
            }
            WireTransferMessage::TransferAck {
                applied_count: *applied_count,
            }
        }
    };

    let serialized = serde_json::to_vec(&wire);
    zeroize_wire_message(&mut wire);
    drop(wire);

    let mut bytes = serialized.map_err(|_| CoreError::InvalidTransferPayload)?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        let size = bytes.len();
        bytes.zeroize();
        return Err(CoreError::PayloadTooLarge {
            size,
            max: MAX_PAYLOAD_BYTES,
        });
    }

    Ok(bytes)
}

/// Parses and validates an [`InnerTransferMessage`], unconditionally zeroizing `plaintext` on all paths.
pub fn decode_transfer_message(plaintext: &mut [u8]) -> Result<InnerTransferMessage, CoreError> {
    let result = decode_transfer_message_inner(plaintext);
    plaintext.zeroize();
    result
}

fn decode_transfer_message_inner(plaintext: &[u8]) -> Result<InnerTransferMessage, CoreError> {
    if plaintext.len() > MAX_PAYLOAD_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: plaintext.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }

    let mut wire: WireTransferMessage =
        serde_json::from_slice(plaintext).map_err(|_| CoreError::InvalidTransferPayload)?;

    let decoded = match &mut wire {
        WireTransferMessage::Manifest { keys } => {
            validate_manifest_keys(keys)?;
            Ok(InnerTransferMessage::Manifest {
                keys: std::mem::take(keys),
            })
        }
        WireTransferMessage::ReceiverApproved => Ok(InnerTransferMessage::ReceiverApproved),
        WireTransferMessage::TransferBundle { entries } => {
            validate_wire_bundle_items(entries)?;
            let items = entries
                .iter_mut()
                .map(|item| TransferItem {
                    key: std::mem::take(&mut item.key),
                    value: SecretString::new(std::mem::take(&mut item.value)),
                })
                .collect();
            Ok(InnerTransferMessage::TransferBundle { entries: items })
        }
        WireTransferMessage::TransferAck { applied_count } => {
            if *applied_count > MAX_VARIABLES {
                Err(CoreError::TooManyVariables {
                    count: *applied_count,
                    max: MAX_VARIABLES,
                })
            } else {
                Ok(InnerTransferMessage::TransferAck {
                    applied_count: *applied_count,
                })
            }
        }
    };

    zeroize_wire_message(&mut wire);
    decoded
}

/// Builds an [`InnerTransferMessage::Manifest`] from a validated [`TransferPackage`].
pub fn manifest_from_package(pkg: &TransferPackage) -> Result<InnerTransferMessage, CoreError> {
    if pkg.is_empty() {
        return Err(CoreError::EmptyTransferPackage);
    }

    let keys = pkg.manifest_keys();
    validate_manifest_keys(&keys)?;
    Ok(InnerTransferMessage::Manifest { keys })
}

/// Builds an [`InnerTransferMessage::TransferBundle`] from a validated [`TransferPackage`].
pub fn bundle_from_package(pkg: &TransferPackage) -> Result<InnerTransferMessage, CoreError> {
    if pkg.is_empty() {
        return Err(CoreError::EmptyTransferPackage);
    }

    let entries: Vec<TransferItem> = pkg
        .entries()
        .iter()
        .map(TransferItem::from_secret_entry)
        .collect();
    validate_bundle_items(&entries)?;
    Ok(InnerTransferMessage::TransferBundle { entries })
}

/// Verifies that `bundle_entries` strictly matches `manifest_keys` with no missing or smuggled keys.
pub fn validate_bundle_matches_manifest(
    manifest_keys: &[String],
    bundle_entries: &[TransferItem],
) -> Result<(), CoreError> {
    if manifest_keys.is_empty()
        || bundle_entries.is_empty()
        || manifest_keys.len() > MAX_VARIABLES
        || bundle_entries.len() > MAX_VARIABLES
        || manifest_keys.len() != bundle_entries.len()
    {
        return Err(CoreError::InvalidTransferPayload);
    }

    let mut expected_keys = HashSet::with_capacity(manifest_keys.len());
    for key in manifest_keys {
        validate_key_name(key)?;
        if !expected_keys.insert(key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
    }

    let mut seen_bundle = HashSet::with_capacity(bundle_entries.len());
    for entry in bundle_entries {
        validate_key_name(&entry.key)?;
        if entry.value.len() > MAX_VALUE_LEN {
            return Err(CoreError::InvalidTransferPayload);
        }
        if !expected_keys.contains(entry.key.as_str()) || !seen_bundle.insert(entry.key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
    }

    if seen_bundle.len() != expected_keys.len() {
        return Err(CoreError::InvalidTransferPayload);
    }

    Ok(())
}

fn validate_manifest_keys(keys: &[String]) -> Result<(), CoreError> {
    if keys.is_empty() {
        return Err(CoreError::InvalidTransferPayload);
    }
    if keys.len() > MAX_VARIABLES {
        return Err(CoreError::TooManyVariables {
            count: keys.len(),
            max: MAX_VARIABLES,
        });
    }

    let mut seen = HashSet::with_capacity(keys.len());
    for key in keys {
        validate_key_name(key)?;
        if !seen.insert(key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
    }

    Ok(())
}

fn validate_bundle_items(entries: &[TransferItem]) -> Result<(), CoreError> {
    if entries.is_empty() {
        return Err(CoreError::InvalidTransferPayload);
    }
    if entries.len() > MAX_VARIABLES {
        return Err(CoreError::TooManyVariables {
            count: entries.len(),
            max: MAX_VARIABLES,
        });
    }

    let mut seen = HashSet::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        validate_key_name(&entry.key)?;
        if !seen.insert(entry.key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
        let size = entry.value.len();
        if size > MAX_VALUE_LEN {
            return Err(CoreError::ValueTooLarge {
                line: idx + 1,
                size,
                max: MAX_VALUE_LEN,
            });
        }
    }

    Ok(())
}

fn validate_wire_bundle_items(entries: &[WireTransferItem]) -> Result<(), CoreError> {
    if entries.is_empty() {
        return Err(CoreError::InvalidTransferPayload);
    }
    if entries.len() > MAX_VARIABLES {
        return Err(CoreError::TooManyVariables {
            count: entries.len(),
            max: MAX_VARIABLES,
        });
    }

    let mut seen = HashSet::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        validate_key_name(&entry.key)?;
        if !seen.insert(entry.key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
        let size = entry.value.len();
        if size > MAX_VALUE_LEN {
            return Err(CoreError::ValueTooLarge {
                line: idx + 1,
                size,
                max: MAX_VALUE_LEN,
            });
        }
    }

    Ok(())
}

fn zeroize_wire_message(wire: &mut WireTransferMessage) {
    match wire {
        WireTransferMessage::Manifest { keys } => {
            for key in keys.iter_mut() {
                key.zeroize();
            }
            keys.clear();
        }
        WireTransferMessage::ReceiverApproved | WireTransferMessage::TransferAck { .. } => {}
        WireTransferMessage::TransferBundle { entries } => {
            for entry in entries.iter_mut() {
                entry.key.zeroize();
                entry.value.zeroize();
            }
            entries.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InnerTransferMessage, TransferItem, bundle_from_package, decode_transfer_message,
        encode_transfer_message, manifest_from_package, validate_bundle_matches_manifest,
    };
    use crate::error::CoreError;
    use crate::limits::{MAX_PAYLOAD_BYTES, MAX_VARIABLES};
    use crate::package::TransferPackage;
    use crate::secret::{SecretEntry, SecretString};

    fn secret_entry(key: &str, value: &str, selected: bool) -> SecretEntry {
        SecretEntry {
            key: key.to_owned(),
            value: SecretString::new(value),
            selected,
        }
    }

    fn transfer_item(key: &str, value: &str) -> TransferItem {
        TransferItem {
            key: key.to_owned(),
            value: SecretString::new(value),
        }
    }

    #[test]
    fn roundtrips_all_four_inner_transfer_variants_and_zeroizes_plaintext() {
        let messages = vec![
            InnerTransferMessage::Manifest {
                keys: vec![String::from("DB_URL"), String::from("API_KEY")],
            },
            InnerTransferMessage::ReceiverApproved,
            InnerTransferMessage::TransferBundle {
                entries: vec![
                    transfer_item("DB_URL", "postgres://demo:secret@localhost/db"),
                    transfer_item("API_KEY", "sk_test_placeholder_999"),
                ],
            },
            InnerTransferMessage::TransferAck { applied_count: 2 },
        ];

        for msg in &messages {
            let mut bytes = encode_transfer_message(msg).expect("encode message");
            let decoded = decode_transfer_message(&mut bytes).expect("decode message");
            assert!(
                bytes.iter().all(|&b| b == 0),
                "plaintext buffer must be zeroized after decode"
            );

            match (msg, decoded) {
                (
                    InnerTransferMessage::Manifest { keys: expected },
                    InnerTransferMessage::Manifest { keys: actual },
                ) => assert_eq!(&actual, expected),
                (
                    InnerTransferMessage::ReceiverApproved,
                    InnerTransferMessage::ReceiverApproved,
                ) => {}
                (
                    InnerTransferMessage::TransferBundle { entries: expected },
                    InnerTransferMessage::TransferBundle { entries: actual },
                ) => {
                    assert_eq!(actual.len(), expected.len());
                    for (exp, act) in expected.iter().zip(actual.iter()) {
                        assert_eq!(act.key, exp.key);
                        assert_eq!(act.value.expose_secret(), exp.value.expose_secret());
                    }
                }
                (
                    InnerTransferMessage::TransferAck {
                        applied_count: expected,
                    },
                    InnerTransferMessage::TransferAck {
                        applied_count: actual,
                    },
                ) => assert_eq!(actual, *expected),
                _ => panic!("decoded variant mismatch"),
            }
        }
    }

    #[test]
    fn debug_and_clear_redact_and_zeroize_secret_values() {
        let item = transfer_item("JWT_SECRET", "super-sensitive-jwt-value");
        let item_dbg = format!("{item:?}");
        assert!(item_dbg.contains("JWT_SECRET"));
        assert!(item_dbg.contains("[REDACTED]"));
        assert!(!item_dbg.contains("super-sensitive-jwt-value"));

        let mut bundle = InnerTransferMessage::TransferBundle {
            entries: vec![item],
        };
        let bundle_dbg = format!("{bundle:?}");
        assert!(bundle_dbg.contains("entry_count: 1"));
        assert!(bundle_dbg.contains("JWT_SECRET"));
        assert!(!bundle_dbg.contains("super-sensitive-jwt-value"));

        bundle.clear();
        match bundle {
            InnerTransferMessage::TransferBundle { entries } => assert!(entries.is_empty()),
            _ => unreachable!(),
        }

        let converted = transfer_item("PORT", "8080").into_secret_entry();
        assert_eq!(converted.key, "PORT");
        assert_eq!(converted.value.expose_secret(), "8080");
        assert!(converted.selected);
    }

    #[test]
    fn rejects_empty_duplicate_invalid_keys_and_zeroizes_plaintext_on_err() {
        let empty_manifest = InnerTransferMessage::Manifest { keys: Vec::new() };
        assert!(matches!(
            encode_transfer_message(&empty_manifest),
            Err(CoreError::InvalidTransferPayload)
        ));

        let dup_manifest = InnerTransferMessage::Manifest {
            keys: vec![String::from("A"), String::from("A")],
        };
        assert!(matches!(
            encode_transfer_message(&dup_manifest),
            Err(CoreError::InvalidTransferPayload)
        ));

        let invalid_key_bundle = InnerTransferMessage::TransferBundle {
            entries: vec![transfer_item("BAD-KEY", "secret")],
        };
        assert!(matches!(
            encode_transfer_message(&invalid_key_bundle),
            Err(CoreError::InvalidKeyName(_))
        ));

        let mut bad_json = b"{\"type\":\"transfer_bundle\",\"entries\":[{\"key\":\"DUP\",\"value\":\"secret_val\"},{\"key\":\"DUP\",\"value\":\"other_secret\"}]}".to_vec();
        let err =
            decode_transfer_message(&mut bad_json).expect_err("duplicate wire keys must fail");
        assert!(matches!(err, CoreError::InvalidTransferPayload));
        assert!(
            bad_json.iter().all(|&b| b == 0),
            "plaintext buffer must be zeroized on error"
        );

        let mut malformed = b"{not-valid-json-secret".to_vec();
        let err_malformed =
            decode_transfer_message(&mut malformed).expect_err("malformed json must fail");
        assert!(matches!(err_malformed, CoreError::InvalidTransferPayload));
        assert!(malformed.iter().all(|&b| b == 0));

        let mut oversized = vec![b'a'; MAX_PAYLOAD_BYTES + 1];
        let err_big = decode_transfer_message(&mut oversized).expect_err("oversized must fail");
        assert!(matches!(err_big, CoreError::PayloadTooLarge { .. }));
        assert!(oversized.iter().all(|&b| b == 0));

        let err_ack = encode_transfer_message(&InnerTransferMessage::TransferAck {
            applied_count: MAX_VARIABLES + 1,
        })
        .expect_err("ack over limit must fail");
        assert!(matches!(err_ack, CoreError::TooManyVariables { .. }));
    }

    #[test]
    fn validates_bundle_matches_manifest_strictly() {
        let pkg = TransferPackage::from_entries(&[
            secret_entry("DB_URL", "postgres://demo@localhost/app", true),
            secret_entry("EXCLUDED", "skip", false),
            secret_entry("APP_PORT", "8080", true),
        ])
        .expect("build package");

        let InnerTransferMessage::Manifest { keys } =
            manifest_from_package(&pkg).expect("manifest from package")
        else {
            panic!("expected manifest");
        };
        let InnerTransferMessage::TransferBundle { entries } =
            bundle_from_package(&pkg).expect("bundle from package")
        else {
            panic!("expected bundle");
        };

        assert!(validate_bundle_matches_manifest(&keys, &entries).is_ok());

        let reordered = vec![entries[1].clone(), entries[0].clone()];
        assert!(validate_bundle_matches_manifest(&keys, &reordered).is_ok());

        let smuggled = vec![
            entries[0].clone(),
            transfer_item("SMUGGLED_KEY", "injected-value"),
        ];
        assert!(matches!(
            validate_bundle_matches_manifest(&keys, &smuggled),
            Err(CoreError::InvalidTransferPayload)
        ));

        let missing = vec![entries[0].clone()];
        assert!(matches!(
            validate_bundle_matches_manifest(&keys, &missing),
            Err(CoreError::InvalidTransferPayload)
        ));
    }
}
