//! Transfer package assembly, validation, risk scanning, and explicit memory cleanup.

use std::fmt;

use crate::error::CoreError;
use crate::limits::{MAX_PAYLOAD_BYTES, MAX_VALUE_LEN, MAX_VARIABLES};
use crate::protocol::validate_key_name;
use crate::scanner::{self, ScanFinding};
use crate::secret::SecretEntry;

/// Validated, pre-scanned collection of selected environment variables ready for transfer.
#[derive(Clone)]
pub struct TransferPackage {
    entries: Vec<SecretEntry>,
    findings: Vec<ScanFinding>,
    estimated_payload_bytes: usize,
}

impl fmt::Debug for TransferPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferPackage")
            .field("entry_count", &self.entries.len())
            .field("manifest_keys", &self.manifest_keys())
            .field("finding_count", &self.findings.len())
            .field("estimated_payload_bytes", &self.estimated_payload_bytes)
            .finish()
    }
}

impl TransferPackage {
    /// Builds a [`TransferPackage`] from selected entries, enforcing key, value, and payload limits.
    pub fn from_entries(entries: &[SecretEntry]) -> Result<Self, CoreError> {
        let selected: Vec<SecretEntry> = entries
            .iter()
            .filter(|entry| entry.selected)
            .cloned()
            .collect();

        if selected.is_empty() {
            return Err(CoreError::EmptyTransferPackage);
        }

        if selected.len() > MAX_VARIABLES {
            return Err(CoreError::TooManyVariables {
                count: selected.len(),
                max: MAX_VARIABLES,
            });
        }

        let mut estimated_payload_bytes: usize = 64;
        for (idx, entry) in selected.iter().enumerate() {
            validate_key_name(&entry.key)?;

            let value_len = entry.value.len();
            if value_len > MAX_VALUE_LEN {
                return Err(CoreError::ValueTooLarge {
                    line: idx + 1,
                    size: value_len,
                    max: MAX_VALUE_LEN,
                });
            }

            estimated_payload_bytes = estimated_payload_bytes
                .saturating_add(entry.key.len())
                .saturating_add(value_len)
                .saturating_add(32);
        }

        if estimated_payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                size: estimated_payload_bytes,
                max: MAX_PAYLOAD_BYTES,
            });
        }

        let findings = scanner::scan_entries(&selected);

        Ok(Self {
            entries: selected,
            findings,
            estimated_payload_bytes,
        })
    }

    /// Returns the selected environment variable entries in transfer order.
    pub fn entries(&self) -> &[SecretEntry] {
        &self.entries
    }

    /// Returns the manifest list of selected variable key names without values.
    pub fn manifest_keys(&self) -> Vec<String> {
        self.entries.iter().map(|entry| entry.key.clone()).collect()
    }

    /// Returns the local heuristic scan findings for the selected entries.
    pub fn findings(&self) -> &[ScanFinding] {
        &self.findings
    }

    /// Returns the number of selected entries in the package.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the package holds zero entries (for example, after [`Self::clear`]).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the conservative estimated JSON wire payload byte size.
    pub fn estimated_payload_bytes(&self) -> usize {
        self.estimated_payload_bytes
    }

    /// Zeroizes all contained secret strings and clears entries, findings, and payload size.
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            entry.value.clear();
        }
        self.entries.clear();
        self.findings.clear();
        self.estimated_payload_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::TransferPackage;
    use crate::error::CoreError;
    use crate::limits::{MAX_PAYLOAD_BYTES, MAX_VALUE_LEN, MAX_VARIABLES};
    use crate::secret::{SecretEntry, SecretString};

    fn entry(key: &str, value: &str, selected: bool) -> SecretEntry {
        SecretEntry {
            key: key.to_owned(),
            value: SecretString::new(value),
            selected,
        }
    }

    #[test]
    fn builds_package_with_selected_entries_only_and_redacts_debug() {
        let inputs = vec![
            entry("APP_PORT", "8080", true),
            entry("EXCLUDED_SECRET", "do-not-include-this-value", false),
            entry("PROD_API_KEY", "selected-secret-value-xyz", true),
        ];

        let mut pkg = TransferPackage::from_entries(&inputs).expect("build transfer package");
        assert_eq!(pkg.len(), 2);
        assert!(!pkg.is_empty());
        assert_eq!(pkg.manifest_keys(), vec!["APP_PORT", "PROD_API_KEY"]);
        assert_eq!(pkg.entries()[0].key, "APP_PORT");
        assert_eq!(pkg.entries()[1].key, "PROD_API_KEY");
        assert_eq!(pkg.findings().len(), 1);
        assert_eq!(pkg.findings()[0].rule_id, "high_risk_key_name");
        assert!(pkg.estimated_payload_bytes() > 64);

        let debug_output = format!("{pkg:?}");
        assert!(debug_output.contains("entry_count: 2"));
        assert!(debug_output.contains("APP_PORT"));
        assert!(debug_output.contains("PROD_API_KEY"));
        assert!(!debug_output.contains("selected-secret-value-xyz"));
        assert!(!debug_output.contains("do-not-include-this-value"));

        pkg.clear();
        assert!(pkg.is_empty());
        assert_eq!(pkg.len(), 0);
        assert!(pkg.entries().is_empty());
        assert!(pkg.findings().is_empty());
        assert_eq!(pkg.estimated_payload_bytes(), 0);
    }

    #[test]
    fn rejects_empty_selection() {
        let inputs = vec![entry("UNSELECTED", "value", false)];
        let err = TransferPackage::from_entries(&inputs).expect_err("must reject empty selection");
        assert!(matches!(err, CoreError::EmptyTransferPackage));
    }

    #[test]
    fn rejects_oversized_value_and_oversized_payload_and_too_many_variables() {
        let huge_value = "V".repeat(MAX_VALUE_LEN + 1);
        let err_val = TransferPackage::from_entries(&[entry("BIG_VAL", &huge_value, true)])
            .expect_err("must reject oversized value");
        assert!(matches!(
            err_val,
            CoreError::ValueTooLarge {
                line: 1,
                size,
                max
            } if size == MAX_VALUE_LEN + 1 && max == MAX_VALUE_LEN
        ));

        let chunk = "X".repeat(MAX_VALUE_LEN);
        let payload_entries = vec![
            entry("PART_1", &chunk, true),
            entry("PART_2", &chunk, true),
            entry("PART_3", &chunk, true),
            entry("PART_4", &chunk, true),
        ];
        let err_payload =
            TransferPackage::from_entries(&payload_entries).expect_err("must reject big payload");
        assert!(matches!(
            err_payload,
            CoreError::PayloadTooLarge { size, max }
                if size > MAX_PAYLOAD_BYTES && max == MAX_PAYLOAD_BYTES
        ));

        let too_many: Vec<SecretEntry> = (0..=MAX_VARIABLES)
            .map(|idx| entry(&format!("KEY_{idx}"), "1", true))
            .collect();
        let err_many =
            TransferPackage::from_entries(&too_many).expect_err("must reject too many variables");
        assert!(matches!(
            err_many,
            CoreError::TooManyVariables { count, max }
                if count == MAX_VARIABLES + 1 && max == MAX_VARIABLES
        ));
    }
}
