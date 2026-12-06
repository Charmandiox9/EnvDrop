//! Static `.env` parser with strict bounds, line tracking, and zero shell evaluation.

use std::collections::HashMap;

use crate::error::CoreError;
use crate::limits::{MAX_ENV_FILE_BYTES, MAX_VALUE_LEN, MAX_VARIABLES};
use crate::policy::AuthorizedPath;
use crate::protocol::validate_key_name;
use crate::secret::{SecretEntry, SecretString, zeroize_string};

/// Specific non-fatal warning category emitted while parsing `.env` input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseWarningKind {
    /// A later entry redefined an already-seen key, overwriting its earlier value.
    DuplicateKeyOverwritten {
        /// Key name that was overwritten.
        key: String,
    },
}

/// Non-fatal diagnostic emitted during `.env` parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseWarning {
    /// 1-based line number where the warning originated.
    pub line: usize,
    /// Specific warning details.
    pub kind: ParseWarningKind,
}

/// Result of parsing a `.env` file or string into redacted entries and warnings.
#[derive(Debug, Clone, Default)]
pub struct ParsedEnv {
    /// Parsed environment variable entries in first-seen key order.
    pub entries: Vec<SecretEntry>,
    /// Non-fatal warnings encountered while parsing.
    pub warnings: Vec<ParseWarning>,
}

/// Parses static `.env` text into [`ParsedEnv`] without shell evaluation or interpolation.
pub fn parse_env_str(input: &str) -> Result<ParsedEnv, CoreError> {
    if input.len() as u64 > MAX_ENV_FILE_BYTES {
        return Err(CoreError::FileTooLarge {
            size: input.len() as u64,
            max: MAX_ENV_FILE_BYTES,
        });
    }

    let content = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = content.as_bytes();
    let mut pos: usize = 0;
    let mut line: usize = 1;

    let mut entries: Vec<SecretEntry> = Vec::new();
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut key_indices: HashMap<String, usize> = HashMap::new();

    while pos < bytes.len() {
        skip_horizontal_ws(bytes, &mut pos);

        if pos >= bytes.len() {
            break;
        }

        if let Some(eol_len) = line_ending_len(bytes, pos) {
            pos += eol_len;
            line += 1;
            continue;
        }

        if bytes[pos] == b'#' {
            skip_to_next_line(bytes, &mut pos, &mut line);
            continue;
        }

        let start_line = line;

        if has_export_prefix(bytes, pos) {
            pos += "export".len();
            skip_horizontal_ws(bytes, &mut pos);
        }

        let mut scan = pos;
        let mut eq_pos = None;
        while scan < bytes.len() {
            if line_ending_len(bytes, scan).is_some() {
                break;
            }
            if bytes[scan] == b'=' {
                eq_pos = Some(scan);
                break;
            }
            scan += 1;
        }

        let Some(eq_idx) = eq_pos else {
            return Err(CoreError::EnvParseError {
                line: start_line,
                reason: "missing '=' separator",
            });
        };

        let raw_key = content[pos..eq_idx].trim_matches([' ', '\t']);
        validate_key_name(raw_key)?;
        let key = raw_key.to_owned();

        pos = eq_idx + 1;
        let val_ws_start = pos;
        skip_horizontal_ws(bytes, &mut pos);
        let had_space_after_eq = pos > val_ws_start;

        let mut value = parse_value(
            content,
            bytes,
            &mut pos,
            &mut line,
            start_line,
            had_space_after_eq,
        )?;

        if value.len() > MAX_VALUE_LEN {
            let size = value.len();
            zeroize_string(&mut value);
            return Err(CoreError::ValueTooLarge {
                line: start_line,
                size,
                max: MAX_VALUE_LEN,
            });
        }

        if let Some(&existing_idx) = key_indices.get(&key) {
            entries[existing_idx].value = SecretString::new(value);
            warnings.push(ParseWarning {
                line: start_line,
                kind: ParseWarningKind::DuplicateKeyOverwritten { key },
            });
        } else {
            if entries.len() >= MAX_VARIABLES {
                zeroize_string(&mut value);
                return Err(CoreError::TooManyVariables {
                    count: entries.len() + 1,
                    max: MAX_VARIABLES,
                });
            }
            let idx = entries.len();
            key_indices.insert(key.clone(), idx);
            entries.push(SecretEntry {
                key,
                value: SecretString::new(value),
                selected: true,
            });
        }
    }

    Ok(ParsedEnv { entries, warnings })
}

/// Reads an authorized `.env` file with bounded I/O and parses it statically.
pub fn parse_env_file(path: &AuthorizedPath) -> Result<ParsedEnv, CoreError> {
    let mut raw = path.read_to_string_bounded()?;
    let result = parse_env_str(&raw);
    zeroize_string(&mut raw);
    result
}

fn parse_value(
    content: &str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
    start_line: usize,
    had_space_after_eq: bool,
) -> Result<String, CoreError> {
    match bytes.get(*pos) {
        Some(&b'\'') => parse_single_quoted(content, bytes, pos, line, start_line),
        Some(&b'"') => parse_double_quoted(content, bytes, pos, line, start_line),
        _ => Ok(parse_unquoted(content, bytes, pos, line, had_space_after_eq).to_owned()),
    }
}

fn parse_single_quoted(
    content: &str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
    start_line: usize,
) -> Result<String, CoreError> {
    *pos += 1;
    let val_start = *pos;

    while *pos < bytes.len() {
        if bytes[*pos] == b'\'' {
            let slice = &content[val_start..*pos];
            *pos += 1;

            if slice.len() > MAX_VALUE_LEN {
                return Err(CoreError::ValueTooLarge {
                    line: start_line,
                    size: slice.len(),
                    max: MAX_VALUE_LEN,
                });
            }

            let mut value = String::with_capacity(slice.len());
            value.push_str(slice);
            if let Err(err) = consume_trailing_quote_line(bytes, pos, line) {
                zeroize_string(&mut value);
                return Err(err);
            }
            return Ok(value);
        }

        if bytes[*pos] == b'\n' {
            *line += 1;
        }
        *pos += 1;
    }

    Err(CoreError::EnvParseError {
        line: start_line,
        reason: "unterminated single-quoted value",
    })
}

fn parse_double_quoted(
    content: &str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
    start_line: usize,
) -> Result<String, CoreError> {
    *pos += 1;
    let mut value = String::new();

    while *pos < bytes.len() {
        match bytes[*pos] {
            b'"' => {
                *pos += 1;
                if value.len() > MAX_VALUE_LEN {
                    let size = value.len();
                    zeroize_string(&mut value);
                    return Err(CoreError::ValueTooLarge {
                        line: start_line,
                        size,
                        max: MAX_VALUE_LEN,
                    });
                }
                if let Err(err) = consume_trailing_quote_line(bytes, pos, line) {
                    zeroize_string(&mut value);
                    return Err(err);
                }
                return Ok(value);
            }
            b'\\' => {
                if *pos + 1 >= bytes.len() {
                    zeroize_string(&mut value);
                    return Err(CoreError::EnvParseError {
                        line: start_line,
                        reason: "unterminated double-quoted value",
                    });
                }
                match bytes[*pos + 1] {
                    b'n' => {
                        value.push('\n');
                        *pos += 2;
                    }
                    b'r' => {
                        value.push('\r');
                        *pos += 2;
                    }
                    b't' => {
                        value.push('\t');
                        *pos += 2;
                    }
                    b'"' => {
                        value.push('"');
                        *pos += 2;
                    }
                    b'\\' => {
                        value.push('\\');
                        *pos += 2;
                    }
                    _ => {
                        value.push('\\');
                        let ch = content[*pos + 1..]
                            .chars()
                            .next()
                            .expect("remaining UTF-8 slice is non-empty");
                        if ch == '\n' {
                            *line += 1;
                        }
                        value.push(ch);
                        *pos += 1 + ch.len_utf8();
                    }
                }
            }
            _ => {
                let ch = content[*pos..]
                    .chars()
                    .next()
                    .expect("remaining UTF-8 slice is non-empty");
                if ch == '\n' {
                    *line += 1;
                }
                value.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }

    zeroize_string(&mut value);
    Err(CoreError::EnvParseError {
        line: start_line,
        reason: "unterminated double-quoted value",
    })
}

fn parse_unquoted<'a>(
    content: &'a str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
    had_space_after_eq: bool,
) -> &'a str {
    let val_start = *pos;
    let mut val_end = *pos;
    while val_end < bytes.len() && line_ending_len(bytes, val_end).is_none() {
        val_end += 1;
    }

    *pos = val_end;
    if let Some(eol_len) = line_ending_len(bytes, *pos) {
        *pos += eol_len;
        *line += 1;
    }

    let raw_slice = &content[val_start..val_end];
    let raw_bytes = raw_slice.as_bytes();
    let mut comment_idx = raw_slice.len();

    if had_space_after_eq && raw_bytes.first() == Some(&b'#') {
        comment_idx = 0;
    } else {
        for idx in 1..raw_bytes.len() {
            if raw_bytes[idx] == b'#' && (raw_bytes[idx - 1] == b' ' || raw_bytes[idx - 1] == b'\t')
            {
                comment_idx = idx;
                break;
            }
        }
    }

    raw_slice[..comment_idx].trim_end_matches([' ', '\t'])
}

fn consume_trailing_quote_line(
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
) -> Result<(), CoreError> {
    skip_horizontal_ws(bytes, pos);
    if *pos >= bytes.len() {
        return Ok(());
    }
    if let Some(eol_len) = line_ending_len(bytes, *pos) {
        *pos += eol_len;
        *line += 1;
        return Ok(());
    }
    if bytes[*pos] == b'#' {
        skip_to_next_line(bytes, pos, line);
        return Ok(());
    }
    Err(CoreError::EnvParseError {
        line: *line,
        reason: "unexpected trailing characters after closing quote",
    })
}

fn has_export_prefix(bytes: &[u8], pos: usize) -> bool {
    bytes[pos..].starts_with(b"export")
        && matches!(bytes.get(pos + "export".len()), Some(b' ' | b'\t'))
}

fn skip_horizontal_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && (bytes[*pos] == b' ' || bytes[*pos] == b'\t') {
        *pos += 1;
    }
}

fn line_ending_len(bytes: &[u8], pos: usize) -> Option<usize> {
    match bytes.get(pos) {
        Some(&b'\n') => Some(1),
        Some(&b'\r') if bytes.get(pos + 1) == Some(&b'\n') => Some(2),
        _ => None,
    }
}

fn skip_to_next_line(bytes: &[u8], pos: &mut usize, line: &mut usize) {
    while *pos < bytes.len() {
        if let Some(eol_len) = line_ending_len(bytes, *pos) {
            *pos += eol_len;
            *line += 1;
            break;
        }
        *pos += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ParseWarningKind, parse_env_file, parse_env_str};
    use crate::error::CoreError;
    use crate::limits::{MAX_VALUE_LEN, MAX_VARIABLES};
    use crate::policy::AuthorizedPath;

    #[test]
    fn parses_sample_fixture_file() {
        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .join("fixtures")
            .join("sample.env");
        let authorized =
            AuthorizedPath::authorize_existing_file(fixture_path).expect("authorize fixture");
        let parsed = parse_env_file(&authorized).expect("parse sample.env fixture");

        assert!(parsed.warnings.is_empty());
        assert_eq!(parsed.entries.len(), 6);
        assert_eq!(parsed.entries[0].key, "DUMMY_DATABASE_URL");
        assert_eq!(
            parsed.entries[0].value.expose_secret(),
            "postgres://demo_user:demo_pass@localhost:5432/envdrop_demo"
        );
        assert_eq!(parsed.entries[1].key, "DEMO_JWT_SECRET");
        assert_eq!(
            parsed.entries[1].value.expose_secret(),
            "placeholder-jwt-signing-secret-for-tests"
        );
        assert_eq!(parsed.entries[3].key, "DEMO_EXCLUDED_KEY");
        assert_eq!(
            parsed.entries[3].value.expose_secret(),
            "placeholder-excluded-value-not-real"
        );
        assert!(parsed.entries.iter().all(|entry| entry.selected));
    }

    #[test]
    fn parses_comments_blank_lines_bom_and_export_prefix() {
        let input = "\u{feff}\n  # comment\r\n\t\r\nexport FOO=bar\r\nexport\tBAR = baz\nexport_token=1\nexport=2\n";
        let parsed = parse_env_str(input).expect("parse input");
        assert_eq!(parsed.entries.len(), 4);
        assert_eq!(parsed.entries[0].key, "FOO");
        assert_eq!(parsed.entries[0].value.expose_secret(), "bar");
        assert_eq!(parsed.entries[1].key, "BAR");
        assert_eq!(parsed.entries[1].value.expose_secret(), "baz");
        assert_eq!(parsed.entries[2].key, "export_token");
        assert_eq!(parsed.entries[2].value.expose_secret(), "1");
        assert_eq!(parsed.entries[3].key, "export");
        assert_eq!(parsed.entries[3].value.expose_secret(), "2");
    }

    #[test]
    fn parses_single_and_double_quotes_with_escapes() {
        let input = concat!(
            "SINGLE='raw\\n\\t\"value\"' # trailing comment\n",
            "DOUBLE=\"line1\\nline2\\r\\t\\\"quoted\\\"\\\\end\\x\"  \n",
            "EMPTY_SQ=''\n",
            "EMPTY_DQ=\"\"\n",
        );
        let parsed = parse_env_str(input).expect("parse quotes");
        assert_eq!(
            parsed.entries[0].value.expose_secret(),
            "raw\\n\\t\"value\""
        );
        assert_eq!(
            parsed.entries[1].value.expose_secret(),
            "line1\nline2\r\t\"quoted\"\\end\\x"
        );
        assert_eq!(parsed.entries[2].value.expose_secret(), "");
        assert_eq!(parsed.entries[3].value.expose_secret(), "");
    }

    #[test]
    fn parses_multiline_single_and_double_quotes_including_pem_block() {
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n-----END ",
            "PRIVATE KEY-----"
        );
        let input = format!("MULTILINE_SQ='first\nsecond\nthird'\nPEM_KEY=\"{pem}\"\nAFTER=ok\n");
        let parsed = parse_env_str(&input).expect("parse multiline");
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(
            parsed.entries[0].value.expose_secret(),
            "first\nsecond\nthird"
        );
        assert_eq!(parsed.entries[1].value.expose_secret(), pem);
        assert_eq!(parsed.entries[2].key, "AFTER");
        assert_eq!(parsed.entries[2].value.expose_secret(), "ok");
    }

    #[test]
    fn handles_inline_hash_comments_and_preserves_unspaced_hashes() {
        let input = concat!(
            "DB_URL=postgres://u:p@h/db#frag\n",
            "COLOR=#fff\n",
            "WITH_COMMENT=hello # inline comment\n",
            "TAB_COMMENT=world\t# tab comment\n",
            "SPACE_ONLY_COMMENT= # only comment\n",
        );
        let parsed = parse_env_str(input).expect("parse hash cases");
        assert_eq!(
            parsed.entries[0].value.expose_secret(),
            "postgres://u:p@h/db#frag"
        );
        assert_eq!(parsed.entries[1].value.expose_secret(), "#fff");
        assert_eq!(parsed.entries[2].value.expose_secret(), "hello");
        assert_eq!(parsed.entries[3].value.expose_secret(), "world");
        assert_eq!(parsed.entries[4].value.expose_secret(), "");
    }

    #[test]
    fn overwrites_duplicate_keys_and_records_warning() {
        let input = "FIRST=one\nSECOND=two\nFIRST=updated\n";
        let parsed = parse_env_str(input).expect("parse duplicates");
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].key, "FIRST");
        assert_eq!(parsed.entries[0].value.expose_secret(), "updated");
        assert_eq!(parsed.entries[1].key, "SECOND");
        assert_eq!(parsed.entries[1].value.expose_secret(), "two");
        assert_eq!(parsed.warnings.len(), 1);
        assert_eq!(parsed.warnings[0].line, 3);
        assert_eq!(
            parsed.warnings[0].kind,
            ParseWarningKind::DuplicateKeyOverwritten {
                key: String::from("FIRST"),
            }
        );
    }

    #[test]
    fn rejects_syntax_errors_with_accurate_lines() {
        let err_missing_eq = parse_env_str("OK=1\nNO_SEPARATOR\n").expect_err("missing eq");
        assert!(matches!(
            err_missing_eq,
            CoreError::EnvParseError {
                line: 2,
                reason: "missing '=' separator"
            }
        ));

        let err_sq = parse_env_str("OK=1\nSQ='unterminated\nmore").expect_err("unterminated sq");
        assert!(matches!(
            err_sq,
            CoreError::EnvParseError {
                line: 2,
                reason: "unterminated single-quoted value"
            }
        ));

        let err_dq = parse_env_str("OK=1\nDQ=\"unterminated\nmore").expect_err("unterminated dq");
        assert!(matches!(
            err_dq,
            CoreError::EnvParseError {
                line: 2,
                reason: "unterminated double-quoted value"
            }
        ));

        let err_trailing =
            parse_env_str("ML=\"line1\nline2\" trailing\n").expect_err("trailing chars");
        assert!(matches!(
            err_trailing,
            CoreError::EnvParseError {
                line: 2,
                reason: "unexpected trailing characters after closing quote"
            }
        ));

        let err_key = parse_env_str("BAD-KEY=val\n").expect_err("invalid key");
        assert!(matches!(err_key, CoreError::InvalidKeyName(_)));
    }

    #[test]
    fn rejects_oversized_value_and_too_many_variables() {
        let big_val = "A".repeat(MAX_VALUE_LEN + 1);
        let input = format!("BIG_KEY={big_val}\n");
        let err_val = parse_env_str(&input).expect_err("value too large");
        assert!(matches!(
            err_val,
            CoreError::ValueTooLarge {
                line: 1,
                size,
                max
            } if size == MAX_VALUE_LEN + 1 && max == MAX_VALUE_LEN
        ));

        let mut many_lines = String::new();
        for i in 0..=MAX_VARIABLES {
            many_lines.push_str(&format!("KEY_{i}=v\n"));
        }
        let err_vars = parse_env_str(&many_lines).expect_err("too many variables");
        assert!(matches!(
            err_vars,
            CoreError::TooManyVariables { count, max }
                if count == MAX_VARIABLES + 1 && max == MAX_VARIABLES
        ));
    }

    #[test]
    fn parsed_env_debug_redacts_secret_values() {
        let parsed = parse_env_str("SECRET_TOKEN=super-sensitive-value-123\n").expect("parse");
        let rendered = format!("{parsed:?}");
        assert!(rendered.contains("SECRET_TOKEN"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("super-sensitive-value-123"));
    }
}
