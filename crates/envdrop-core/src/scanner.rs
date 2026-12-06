//! Local heuristic secret scanner for pre-transfer risk review.

use std::collections::HashSet;

use crate::secret::SecretEntry;

/// Risk severity assigned to a heuristic secret scan finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    /// Potentially sensitive value or key naming convention.
    Medium,
    /// Value matches a recognized credential format or connection string with password.
    High,
    /// Value contains private key material.
    Critical,
}

impl RiskLevel {
    /// Returns a lowercase string label for the risk level.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Non-secret heuristic warning produced for an environment variable entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanFinding {
    /// Environment variable key associated with the finding.
    pub key: String,
    /// Severity level of the finding.
    pub risk: RiskLevel,
    /// Stable rule identifier.
    pub rule_id: &'static str,
    /// Human-readable description without any secret substring.
    pub message: &'static str,
}

const KNOWN_TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "github_pat_",
    "sk_live_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "sk-proj-",
];

const CONNECTION_SCHEMES: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
    "amqp",
    "amqps",
];

const HIGH_RISK_KEY_MARKERS: &[&str] = &[
    "PROD",
    "PRODUCTION",
    "LIVE",
    "PRIVATE_KEY",
    "ROOT_PASSWORD",
    "MASTER_KEY",
    "STRIPE_SECRET",
    "AWS_SECRET",
];

/// Scans a single [`SecretEntry`] and returns deduplicated heuristic findings.
pub fn scan_entry(entry: &SecretEntry) -> Vec<ScanFinding> {
    let value = entry.value.expose_secret();
    let mut findings = Vec::new();

    let pem_fired = is_pem_private_key(value);
    if pem_fired {
        findings.push(ScanFinding {
            key: entry.key.clone(),
            risk: RiskLevel::Critical,
            rule_id: "pem_private_key",
            message: "value appears to contain a PEM-encoded private key",
        });
    }

    let token_fired = has_known_token_prefix(value);
    if token_fired {
        findings.push(ScanFinding {
            key: entry.key.clone(),
            risk: RiskLevel::High,
            rule_id: "known_token_prefix",
            message: "value matches a known secret token prefix",
        });
    }

    if has_connection_string_credentials(value) {
        findings.push(ScanFinding {
            key: entry.key.clone(),
            risk: RiskLevel::High,
            rule_id: "connection_string_credentials",
            message: "value contains a connection string with embedded credentials",
        });
    }

    if is_jwt_token(value) {
        findings.push(ScanFinding {
            key: entry.key.clone(),
            risk: RiskLevel::Medium,
            rule_id: "jwt_token",
            message: "value resembles a JSON Web Token (JWT)",
        });
    }

    if !pem_fired && !token_fired && !value.is_empty() && has_high_risk_key_name(&entry.key) {
        findings.push(ScanFinding {
            key: entry.key.clone(),
            risk: RiskLevel::Medium,
            rule_id: "high_risk_key_name",
            message: "variable key name suggests a high-sensitivity or production secret",
        });
    }

    findings
}

/// Scans a slice of [`SecretEntry`] items and deduplicates findings per `(key, rule_id)`.
pub fn scan_entries(entries: &[SecretEntry]) -> Vec<ScanFinding> {
    let mut seen: HashSet<(&str, &'static str)> = HashSet::new();
    let mut all_findings = Vec::new();

    for entry in entries {
        for finding in scan_entry(entry) {
            if seen.insert((entry.key.as_str(), finding.rule_id)) {
                all_findings.push(finding);
            }
        }
    }

    all_findings
}

fn is_pem_private_key(value: &str) -> bool {
    value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----")
}

fn has_known_token_prefix(value: &str) -> bool {
    if KNOWN_TOKEN_PREFIXES
        .iter()
        .any(|prefix| value.contains(prefix))
    {
        return true;
    }

    has_aws_access_key(value) || has_google_api_key(value)
}

fn has_aws_access_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (idx, _) in value.match_indices("AKIA") {
        let Some(suffix) = bytes.get(idx + 4..idx + 20) else {
            continue;
        };
        if suffix
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn has_google_api_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (idx, _) in value.match_indices("AIza") {
        let Some(suffix) = bytes.get(idx + 4..idx + 35) else {
            continue;
        };
        if suffix
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
        {
            return true;
        }
    }
    false
}

fn has_connection_string_credentials(value: &str) -> bool {
    if !value.contains("://") || !value.contains('@') {
        return false;
    }

    for (scheme_end, _) in value.match_indices("://") {
        let before_scheme = &value[..scheme_end];
        let scheme_start = before_scheme
            .rfind(|ch: char| ch.is_ascii_whitespace() || matches!(ch, ',' | ';' | '"' | '\''))
            .map_or(0, |idx| idx + 1);
        let scheme = before_scheme[scheme_start..].to_ascii_lowercase();
        if !CONNECTION_SCHEMES.contains(&scheme.as_str()) {
            continue;
        }

        let after_scheme = &value[scheme_end + 3..];
        let authority_end = after_scheme
            .find(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '/' | '?' | '#'))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];

        if let Some((userinfo, _host)) = authority.rsplit_once('@')
            && let Some((user, pass)) = userinfo.split_once(':')
            && !user.is_empty()
            && !pass.is_empty()
        {
            return true;
        }
    }

    false
}

fn is_jwt_token(value: &str) -> bool {
    if !value.starts_with("eyJ") {
        return false;
    }

    let mut segments = value.split('.');
    let (Some(seg1), Some(seg2), Some(seg3), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };

    [seg1, seg2, seg3].into_iter().all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'='))
    })
}

fn has_high_risk_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    HIGH_RISK_KEY_MARKERS
        .iter()
        .any(|marker| upper.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::{RiskLevel, scan_entries, scan_entry};
    use crate::secret::{SecretEntry, SecretString};

    fn make_entry(key: &str, value: String) -> SecretEntry {
        SecretEntry {
            key: key.to_owned(),
            value: SecretString::new(value),
            selected: true,
        }
    }

    #[test]
    fn detects_pem_private_key() {
        let pem = format!(
            "{}RSA {}\nMIIEowIBAAKCAQEAtest\n{}RSA {}",
            "-----BEGIN ", "PRIVATE KEY-----", "-----END ", "PRIVATE KEY-----"
        );
        let entry = make_entry("SIGNING_PRIVATE_KEY", pem);
        let findings = scan_entry(&entry);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "pem_private_key");
        assert_eq!(findings[0].risk, RiskLevel::Critical);
        assert_eq!(findings[0].risk.label(), "critical");
        assert!(!format!("{:?}", findings[0]).contains("MIIEowIBAAKCAQEAtest"));
    }

    #[test]
    fn detects_known_token_prefixes_without_double_firing_high_risk_key() {
        let samples = [
            (
                "AWS_SECRET_KEY",
                format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            ),
            (
                "GH_TOKEN",
                format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef"),
            ),
            ("GH_OAUTH", format!("{}{}", "gho_", "testtokenvalue1234")),
            (
                "GH_PAT",
                format!("{}{}", "github_pat_", "11AABBCCDD_testtoken"),
            ),
            (
                "STRIPE_SECRET_KEY",
                format!("{}{}", "sk_live_", "test_demo_key_12345"),
            ),
            (
                "STRIPE_RESTRICTED",
                format!("{}{}", "rk_live_", "test_demo_key_12345"),
            ),
            ("SLACK_BOT", format!("{}{}", "xoxb-", "12345-67890-abcdef")),
            ("SLACK_USER", format!("{}{}", "xoxp-", "12345-67890-abcdef")),
            ("OPENAI_KEY", format!("{}{}", "sk-proj-", "demo_test_12345")),
            (
                "GOOGLE_KEY",
                format!("{}{}", "AIza", "SyDemoTestKey_1234567890123456789"),
            ),
        ];

        for (key, value) in samples {
            let entry = make_entry(key, value.clone());
            let findings = scan_entry(&entry);
            assert_eq!(findings.len(), 1, "expected 1 finding for {key}");
            assert_eq!(findings[0].rule_id, "known_token_prefix");
            assert_eq!(findings[0].risk, RiskLevel::High);
            assert!(!format!("{:?}", findings[0]).contains(&value));
        }
    }

    #[test]
    fn detects_connection_string_credentials() {
        let db_url = format!(
            "{}://{}:{}@{}/{}",
            "postgres", "demo_user", "demo_pass", "localhost:5432", "envdrop_demo"
        );
        let entry = make_entry("DATABASE_URL", db_url.clone());
        let findings = scan_entry(&entry);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "connection_string_credentials");
        assert_eq!(findings[0].risk, RiskLevel::High);
        assert!(!format!("{:?}", findings[0]).contains("demo_pass"));
        assert!(!format!("{:?}", findings[0]).contains(&db_url));

        let no_creds = make_entry("REDIS_URL", String::from("redis://localhost:6379/0"));
        assert!(scan_entry(&no_creds).is_empty());

        let https_creds = make_entry(
            "WEBHOOK_URL",
            format!("https://{}:{}@example.com/hook", "user", "pass"),
        );
        assert!(scan_entry(&https_creds).is_empty());
    }

    #[test]
    fn detects_jwt_tokens() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJkZW1vIn0", "dGVzdC1zaWduYXR1cmU="
        );
        let entry = make_entry("AUTH_HEADER_VALUE", jwt.clone());
        let findings = scan_entry(&entry);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "jwt_token");
        assert_eq!(findings[0].risk, RiskLevel::Medium);
        assert_eq!(findings[0].risk.label(), "medium");
        assert!(!format!("{:?}", findings[0]).contains(&jwt));
    }

    #[test]
    fn detects_high_risk_key_name_when_not_superseded() {
        let entry = make_entry("PROD_API_TOKEN", String::from("opaque-non-prefixed-value"));
        let findings = scan_entry(&entry);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "high_risk_key_name");
        assert_eq!(findings[0].risk, RiskLevel::Medium);

        let empty_prod = make_entry("PROD_EMPTY", String::new());
        assert!(scan_entry(&empty_prod).is_empty());
    }

    #[test]
    fn benign_values_produce_no_findings_and_scan_entries_deduplicates() {
        let entries = vec![
            make_entry("APP_PORT", String::from("8080")),
            make_entry("FEATURE_FLAG", String::from("true")),
            make_entry("PROD_FLAG", String::from("enabled")),
            make_entry("PROD_FLAG", String::from("enabled")),
        ];

        let findings = scan_entries(&entries);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].key, "PROD_FLAG");
        assert_eq!(findings[0].rule_id, "high_risk_key_name");
    }
}
