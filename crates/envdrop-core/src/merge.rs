//! Smart `.env` merge planning, conflict resolution, and static `.env` serialization.

use std::collections::{BTreeMap, HashMap, HashSet};

use zeroize::Zeroize as _;

use crate::error::CoreError;
use crate::limits::{MAX_ENV_FILE_BYTES, MAX_VALUE_LEN, MAX_VARIABLES};
use crate::protocol::validate_key_name;
use crate::secret::{SecretEntry, SecretString};

/// Strategy applied when writing incoming variables to a destination `.env` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeMode {
    /// Fail if the destination file already exists; otherwise create a new file.
    Create,
    /// Preserve local-only keys, resolve overlapping keys per policy, and append new keys.
    #[default]
    Combine,
    /// Replace the entire destination file contents with the incoming entries.
    Replace,
}

/// Resolution choice for a key present in both the local destination file and incoming bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictResolution {
    /// Keep the existing local value unchanged.
    KeepLocal,
    /// Overwrite the local value with the incoming transferred value.
    #[default]
    UseIncoming,
}

/// Non-secret key-level preview of how an incoming manifest will merge with a destination file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergePreview {
    /// Whether the destination `.env` file currently exists on disk.
    pub destination_exists: bool,
    /// Keys present in the incoming manifest that do not exist locally.
    pub new_keys: Vec<String>,
    /// Keys present in both the local destination and the incoming manifest.
    pub conflict_keys: Vec<String>,
    /// Keys present only in the local destination file.
    pub kept_local_keys: Vec<String>,
}

/// Extracts key names in order from parsed [`SecretEntry`] items without exposing values.
pub fn existing_keys_from_entries(entries: &[SecretEntry]) -> Vec<String> {
    entries.iter().map(|entry| entry.key.clone()).collect()
}

/// Builds a [`MergePreview`] comparing local destination keys against incoming manifest keys.
pub fn build_merge_preview(
    existing_keys: &[String],
    incoming_manifest_keys: &[String],
    destination_exists: bool,
) -> MergePreview {
    if !destination_exists {
        return MergePreview {
            destination_exists: false,
            new_keys: incoming_manifest_keys.to_vec(),
            conflict_keys: Vec::new(),
            kept_local_keys: Vec::new(),
        };
    }

    let existing_set: HashSet<&str> = existing_keys.iter().map(String::as_str).collect();
    let incoming_set: HashSet<&str> = incoming_manifest_keys.iter().map(String::as_str).collect();

    let mut new_keys = Vec::new();
    let mut conflict_keys = Vec::new();
    for key in incoming_manifest_keys {
        if existing_set.contains(key.as_str()) {
            conflict_keys.push(key.clone());
        } else {
            new_keys.push(key.clone());
        }
    }

    let kept_local_keys = existing_keys
        .iter()
        .filter(|key| !incoming_set.contains(key.as_str()))
        .cloned()
        .collect();

    MergePreview {
        destination_exists: true,
        new_keys,
        conflict_keys,
        kept_local_keys,
    }
}

/// Merges `existing_entries` and `incoming_entries` according to `mode` and per-key `resolutions`.
pub fn apply_merge(
    mode: MergeMode,
    destination_exists: bool,
    existing_entries: &[SecretEntry],
    incoming_entries: &[SecretEntry],
    resolutions: &BTreeMap<String, ConflictResolution>,
) -> Result<Vec<SecretEntry>, CoreError> {
    validate_entry_keys(incoming_entries)?;

    match mode {
        MergeMode::Create => {
            if destination_exists {
                return Err(CoreError::DestinationAlreadyExists);
            }
            if incoming_entries.len() > MAX_VARIABLES {
                return Err(CoreError::TooManyVariables {
                    count: incoming_entries.len(),
                    max: MAX_VARIABLES,
                });
            }
            Ok(clone_selected(incoming_entries))
        }
        MergeMode::Replace => {
            if incoming_entries.len() > MAX_VARIABLES {
                return Err(CoreError::TooManyVariables {
                    count: incoming_entries.len(),
                    max: MAX_VARIABLES,
                });
            }
            Ok(clone_selected(incoming_entries))
        }
        MergeMode::Combine => {
            if !destination_exists || existing_entries.is_empty() {
                if incoming_entries.len() > MAX_VARIABLES {
                    return Err(CoreError::TooManyVariables {
                        count: incoming_entries.len(),
                        max: MAX_VARIABLES,
                    });
                }
                return Ok(clone_selected(incoming_entries));
            }

            let mut incoming_by_key: HashMap<&str, &SecretEntry> =
                HashMap::with_capacity(incoming_entries.len());
            for entry in incoming_entries {
                incoming_by_key.insert(entry.key.as_str(), entry);
            }

            let mut merged = Vec::with_capacity(existing_entries.len() + incoming_entries.len());
            let mut seen_keys = HashSet::with_capacity(existing_entries.len());

            for local in existing_entries {
                validate_key_name(&local.key)?;
                seen_keys.insert(local.key.as_str());

                if let Some(&incoming) = incoming_by_key.get(local.key.as_str()) {
                    let resolution = resolutions.get(&local.key).copied().unwrap_or_default();
                    let chosen_value = match resolution {
                        ConflictResolution::KeepLocal => local.value.clone(),
                        ConflictResolution::UseIncoming => incoming.value.clone(),
                    };
                    merged.push(SecretEntry {
                        key: local.key.clone(),
                        value: chosen_value,
                        selected: true,
                    });
                } else {
                    merged.push(SecretEntry {
                        key: local.key.clone(),
                        value: local.value.clone(),
                        selected: true,
                    });
                }
            }

            for incoming in incoming_entries {
                if !seen_keys.contains(incoming.key.as_str()) {
                    merged.push(SecretEntry {
                        key: incoming.key.clone(),
                        value: incoming.value.clone(),
                        selected: true,
                    });
                }
            }

            if merged.len() > MAX_VARIABLES {
                return Err(CoreError::TooManyVariables {
                    count: merged.len(),
                    max: MAX_VARIABLES,
                });
            }

            Ok(merged)
        }
    }
}

/// Serializes validated [`SecretEntry`] items into static `.env` text wrapped in [`SecretString`].
pub fn serialize_env_entries(entries: &[SecretEntry]) -> Result<SecretString, CoreError> {
    if entries.len() > MAX_VARIABLES {
        return Err(CoreError::TooManyVariables {
            count: entries.len(),
            max: MAX_VARIABLES,
        });
    }

    let mut seen = HashSet::with_capacity(entries.len());
    let mut out = String::new();

    for (idx, entry) in entries.iter().enumerate() {
        if let Err(err) = validate_key_name(&entry.key) {
            out.zeroize();
            return Err(err);
        }

        if !seen.insert(entry.key.as_str()) {
            out.zeroize();
            return Err(CoreError::InvalidTransferPayload);
        }

        let val_len = entry.value.len();
        if val_len > MAX_VALUE_LEN {
            out.zeroize();
            return Err(CoreError::ValueTooLarge {
                line: idx + 1,
                size: val_len,
                max: MAX_VALUE_LEN,
            });
        }

        out.push_str(&entry.key);
        out.push('=');
        write_formatted_value(&mut out, entry.value.expose_secret());
        out.push('\n');

        if out.len() as u64 > MAX_ENV_FILE_BYTES {
            let size = out.len() as u64;
            out.zeroize();
            return Err(CoreError::FileTooLarge {
                size,
                max: MAX_ENV_FILE_BYTES,
            });
        }
    }

    Ok(SecretString::new(out))
}

fn validate_entry_keys(entries: &[SecretEntry]) -> Result<(), CoreError> {
    let mut seen = HashSet::with_capacity(entries.len());
    for entry in entries {
        validate_key_name(&entry.key)?;
        if !seen.insert(entry.key.as_str()) {
            return Err(CoreError::InvalidTransferPayload);
        }
    }
    Ok(())
}

fn clone_selected(entries: &[SecretEntry]) -> Vec<SecretEntry> {
    entries
        .iter()
        .map(|entry| SecretEntry {
            key: entry.key.clone(),
            value: entry.value.clone(),
            selected: true,
        })
        .collect()
}

fn is_safe_unquoted_ascii(val: &str) -> bool {
    !val.is_empty()
        && val.bytes().all(|b| {
            (0x21..=0x7E).contains(&b) && !matches!(b, b'"' | b'\'' | b'#' | b'\\' | b'=' | b'$')
        })
}

fn write_formatted_value(out: &mut String, val: &str) {
    if val.is_empty() {
        return;
    }

    if is_safe_unquoted_ascii(val) {
        out.push_str(val);
        return;
    }

    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::{
        ConflictResolution, MergeMode, apply_merge, build_merge_preview,
        existing_keys_from_entries, serialize_env_entries,
    };
    use crate::env_parser::{parse_env_file, parse_env_str};
    use crate::error::CoreError;
    use crate::limits::{MAX_ENV_FILE_BYTES, MAX_VARIABLES};
    use crate::policy::AuthorizedPath;
    use crate::secret::{SecretEntry, SecretString};

    fn fixture_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .join("fixtures")
            .join(name)
    }

    fn entry(key: &str, value: &str) -> SecretEntry {
        SecretEntry {
            key: key.to_owned(),
            value: SecretString::new(value),
            selected: true,
        }
    }

    #[test]
    fn preview_and_merge_modes_work_with_project_fixtures() {
        let sample_auth = AuthorizedPath::authorize_existing_file(fixture_path("sample.env"))
            .expect("authorize sample.env");
        let conflict_auth =
            AuthorizedPath::authorize_existing_file(fixture_path("sample-conflict.env"))
                .expect("authorize sample-conflict.env");

        let sample_entries = parse_env_file(&sample_auth)
            .expect("parse sample.env")
            .entries;
        let conflict_entries = parse_env_file(&conflict_auth)
            .expect("parse sample-conflict.env")
            .entries;

        let incoming_keys = existing_keys_from_entries(&sample_entries);
        let existing_keys = existing_keys_from_entries(&conflict_entries);

        let new_preview = build_merge_preview(&[], &incoming_keys, false);
        assert!(!new_preview.destination_exists);
        assert_eq!(new_preview.new_keys, incoming_keys);
        assert!(new_preview.conflict_keys.is_empty());
        assert!(new_preview.kept_local_keys.is_empty());

        let combine_preview = build_merge_preview(&existing_keys, &incoming_keys, true);
        assert!(combine_preview.destination_exists);
        assert_eq!(
            combine_preview.conflict_keys,
            vec!["DUMMY_DATABASE_URL", "DEMO_JWT_SECRET", "DEMO_APP_PORT"]
        );
        assert_eq!(
            combine_preview.new_keys,
            vec!["DEMO_REDIS_URL", "DEMO_EXCLUDED_KEY", "DEMO_FEATURE_FLAG"]
        );
        assert_eq!(combine_preview.kept_local_keys, vec!["DEMO_LOCAL_ONLY_VAR"]);

        let err_create = apply_merge(
            MergeMode::Create,
            true,
            &conflict_entries,
            &sample_entries,
            &BTreeMap::new(),
        )
        .expect_err("create must fail when destination exists");
        assert!(matches!(err_create, CoreError::DestinationAlreadyExists));

        let created = apply_merge(
            MergeMode::Create,
            false,
            &[],
            &sample_entries,
            &BTreeMap::new(),
        )
        .expect("create succeeds when destination is absent");
        assert_eq!(created.len(), sample_entries.len());

        let mut resolutions = BTreeMap::new();
        resolutions.insert(String::from("DEMO_APP_PORT"), ConflictResolution::KeepLocal);
        resolutions.insert(
            String::from("DUMMY_DATABASE_URL"),
            ConflictResolution::UseIncoming,
        );

        let combined = apply_merge(
            MergeMode::Combine,
            true,
            &conflict_entries,
            &sample_entries,
            &resolutions,
        )
        .expect("combine merge");

        let by_key: BTreeMap<&str, &str> = combined
            .iter()
            .map(|e| (e.key.as_str(), e.value.expose_secret()))
            .collect();
        assert_eq!(
            by_key.get("DUMMY_DATABASE_URL"),
            Some(&"postgres://demo_user:demo_pass@localhost:5432/envdrop_demo")
        );
        assert_eq!(
            by_key.get("DEMO_JWT_SECRET"),
            Some(&"placeholder-jwt-signing-secret-for-tests")
        );
        assert_eq!(by_key.get("DEMO_APP_PORT"), Some(&"9090"));
        assert_eq!(
            by_key.get("DEMO_LOCAL_ONLY_VAR"),
            Some(&"kept-during-merge")
        );
        assert_eq!(
            by_key.get("DEMO_REDIS_URL"),
            Some(&"redis://localhost:6379/0")
        );
        assert_eq!(by_key.get("DEMO_FEATURE_FLAG"), Some(&"true"));

        let replaced = apply_merge(
            MergeMode::Replace,
            true,
            &conflict_entries,
            &sample_entries,
            &resolutions,
        )
        .expect("replace merge");
        assert_eq!(replaced.len(), sample_entries.len());
        assert!(
            !replaced
                .iter()
                .any(|entry| entry.key == "DEMO_LOCAL_ONLY_VAR")
        );
    }

    #[test]
    fn serialize_and_parse_roundtrip_preserves_edge_case_values_byte_for_byte() {
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nLINE1\nLINE2\n-----END ",
            "PRIVATE KEY-----"
        );
        let original = vec![
            entry("EMPTY_VAL", ""),
            entry("PLAIN_URL", "postgres://user:pass@localhost:5432/db"),
            entry("MULTILINE_PEM", pem),
            entry("SPACES_AND_HASH", "  hello # world  "),
            entry("QUOTES_AND_SLASH", "\"quoted\" 'single' \\back\\slash\\n"),
            entry("CTRL_ESCAPES", "a\tb\rc\nd"),
            entry("UNICODE_VAL", "café ☕ #1 = ok $HOME"),
            entry("COLOR_HEX", "#ff00aa"),
        ];

        let serialized = serialize_env_entries(&original).expect("serialize entries");
        let reparsed = parse_env_str(serialized.expose_secret()).expect("reparse serialized .env");

        assert!(reparsed.warnings.is_empty());
        assert_eq!(reparsed.entries.len(), original.len());
        for (exp, act) in original.iter().zip(reparsed.entries.iter()) {
            assert_eq!(act.key, exp.key);
            assert_eq!(act.value.expose_secret(), exp.value.expose_secret());
        }
    }

    #[test]
    fn serialize_rejects_duplicates_too_many_and_oversized_output() {
        let dup_err = serialize_env_entries(&[entry("SAME", "1"), entry("SAME", "2")])
            .expect_err("duplicate key must fail");
        assert!(matches!(dup_err, CoreError::InvalidTransferPayload));

        let too_many: Vec<SecretEntry> = (0..=MAX_VARIABLES)
            .map(|idx| entry(&format!("K_{idx}"), "1"))
            .collect();
        let many_err = serialize_env_entries(&too_many).expect_err("too many vars must fail");
        assert!(matches!(many_err, CoreError::TooManyVariables { .. }));

        let big_val = "X".repeat(64 * 1024);
        let huge_entries: Vec<SecretEntry> = (0..5)
            .map(|idx| entry(&format!("BIG_{idx}"), &big_val))
            .collect();
        let size_err = serialize_env_entries(&huge_entries).expect_err("oversized file must fail");
        assert!(matches!(
            size_err,
            CoreError::FileTooLarge { max, .. } if max == MAX_ENV_FILE_BYTES
        ));
    }
}
