//! Phase 6 threat-model security integration test suite for `envdrop-core`.

use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use envdrop_core::crypto::{PakeAttemptGuard, PakeHandshake, SecureChannel};
use envdrop_core::env_parser::parse_env_file;
use envdrop_core::error::CoreError;
use envdrop_core::git_protect::inspect_git_protection;
use envdrop_core::invite::InviteCode;
use envdrop_core::limits::{MAX_ENV_FILE_BYTES, MAX_PAKE_ATTEMPTS, PROTOCOL_VERSION};
use envdrop_core::logging::{redact_for_log, sanitized_panic_message};
use envdrop_core::package::TransferPackage;
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::{SessionRole, WireEnvelope, WirePayload};
use envdrop_core::safe_write::write_env_atomic;
use envdrop_core::secret::{SecretEntry, SecretString};
use envdrop_core::transfer::{InnerTransferMessage, TransferItem};

const VALID_SESSION_ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_SESSION_ID: &str = "fedcba9876543210fedcba9876543210";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "envdrop_sec_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp test directory");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn count_temp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("read temp directory")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".envdrop-tmp-"))
        })
        .count()
}

fn establish_channel_pair(
    passphrase_tx: &str,
    passphrase_rx: &str,
) -> (SecureChannel, SecureChannel) {
    let (tx_pake, tx_msg) = PakeHandshake::start(
        SessionRole::Sender,
        VALID_SESSION_ID.to_owned(),
        passphrase_tx,
    )
    .expect("start sender pake");
    let (rx_pake, rx_msg) = PakeHandshake::start(
        SessionRole::Receiver,
        VALID_SESSION_ID.to_owned(),
        passphrase_rx,
    )
    .expect("start receiver pake");

    let tx_channel = tx_pake.finish(&rx_msg).expect("finish sender pake");
    let rx_channel = rx_pake.finish(&tx_msg).expect("finish receiver pake");
    (tx_channel, rx_channel)
}

fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
}

fn create_dir_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
}

fn is_symlink_privilege_unavailable(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314)
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        if let Some(unc_tail) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc_tail}"));
        }
        if let Some(plain) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(plain);
        }
    }
    path.to_path_buf()
}

fn assert_restrictive_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(path)
            .expect("read written file metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let icacls_bin = PathBuf::from(system_root)
            .join("System32")
            .join("icacls.exe");
        let stripped = strip_windows_verbatim_prefix(path);

        let out = Command::new(icacls_bin)
            .arg(&stripped)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("execute icacls permission check");
        assert!(out.status.success(), "icacls inspection failed");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("(I)"),
            "unexpected inherited ACE in icacls output: {stdout}"
        );
        assert!(
            !stdout.contains("Everyone"),
            "unexpected Everyone ACE in icacls output: {stdout}"
        );
        assert!(
            !stdout.contains("BUILTIN\\Users"),
            "unexpected BUILTIN\\Users ACE in icacls output: {stdout}"
        );
        assert!(
            !stdout.contains("Authenticated Users"),
            "unexpected Authenticated Users ACE in icacls output: {stdout}"
        );
    }
}

#[test]
fn pake_brute_force_lockout_after_max_attempts() {
    assert_eq!(MAX_PAKE_ATTEMPTS, 5);

    let mut guard = PakeAttemptGuard::new(MAX_PAKE_ATTEMPTS);
    assert_eq!(guard.remaining_attempts(), MAX_PAKE_ATTEMPTS);
    assert!(!guard.is_locked());

    let wrong_codes = [
        "WRONG-CODE-1",
        "WRONG-CODE-2",
        "WRONG-CODE-3",
        "WRONG-CODE-4",
        "WRONG-CODE-5",
    ];

    for (idx, wrong_pass) in wrong_codes.iter().enumerate() {
        let (mut tx, mut rx) = establish_channel_pair("VALID-PASS-CODE-7788", wrong_pass);
        assert_ne!(tx.sas(), rx.sas());
        assert_ne!(tx.sas().display_combined(), rx.sas().display_combined());

        let tx_confirm = tx.encrypt_key_confirm().expect("encrypt tx key confirm");
        assert!(matches!(
            rx.verify_key_confirm(&tx_confirm),
            Err(CoreError::AuthenticationFailed)
        ));

        let attempt_num = u8::try_from(idx + 1).expect("attempt index fits u8");
        let record_res = guard.record_failure();
        assert_eq!(
            guard.remaining_attempts(),
            MAX_PAKE_ATTEMPTS.saturating_sub(attempt_num)
        );

        if attempt_num < MAX_PAKE_ATTEMPTS {
            assert!(
                record_res.is_ok(),
                "attempt {attempt_num} should not lock yet"
            );
            assert!(!guard.is_locked());
        } else {
            assert!(matches!(
                record_res,
                Err(CoreError::PakeAttemptsExceeded {
                    max: MAX_PAKE_ATTEMPTS
                })
            ));
            assert!(guard.is_locked());
            assert_eq!(guard.remaining_attempts(), 0);
        }
    }

    assert!(guard.is_locked());
    let (mut tx_6, mut rx_6) = establish_channel_pair("VALID-PASS-CODE-7788", "WRONG-CODE-6");
    let tx_confirm_6 = tx_6.encrypt_key_confirm().expect("encrypt 6th key confirm");
    assert!(matches!(
        rx_6.verify_key_confirm(&tx_confirm_6),
        Err(CoreError::AuthenticationFailed)
    ));
    assert!(matches!(
        guard.record_failure(),
        Err(CoreError::PakeAttemptsExceeded {
            max: MAX_PAKE_ATTEMPTS
        })
    ));
    assert!(guard.is_locked());
    assert_eq!(guard.remaining_attempts(), 0);
}

#[test]
fn replay_out_of_order_aad_and_ciphertext_tampering_rejected() {
    let (mut tx, mut rx) = establish_channel_pair("ABCD-EFGH-JKLM-NPQR", "ABCD-EFGH-JKLM-NPQR");

    // Complete seq = 1 key confirmation.
    let tx_confirm = tx.encrypt_key_confirm().expect("tx key confirm");
    rx.verify_key_confirm(&tx_confirm)
        .expect("rx verifies tx key confirm");
    let rx_confirm = rx.encrypt_key_confirm().expect("rx key confirm");
    tx.verify_key_confirm(&rx_confirm)
        .expect("tx verifies rx key confirm");

    // Replaying seq = 1 key confirm must fail with ReplayDetected.
    assert!(matches!(
        rx.verify_key_confirm(&tx_confirm),
        Err(CoreError::ReplayDetected {
            received: 1,
            last_accepted: 1
        })
    ));
    assert!(matches!(
        rx.decrypt_frame(&tx_confirm),
        Err(CoreError::ReplayDetected {
            received: 1,
            last_accepted: 1
        })
    ));

    // seq = 2 accepted, then replaying seq = 2 rejected.
    let frame_2 = tx.encrypt_frame(b"FRAME_TWO").expect("encrypt seq 2");
    assert_eq!(
        rx.decrypt_frame(&frame_2).expect("decrypt seq 2"),
        b"FRAME_TWO"
    );
    assert!(matches!(
        rx.decrypt_frame(&frame_2),
        Err(CoreError::ReplayDetected {
            received: 2,
            last_accepted: 2
        })
    ));

    // Send seq = 3 and seq = 4, decrypt seq = 4 first, then feed seq = 3 -> ReplayDetected.
    let frame_3 = tx.encrypt_frame(b"FRAME_THREE").expect("encrypt seq 3");
    let frame_4 = tx.encrypt_frame(b"FRAME_FOUR").expect("encrypt seq 4");
    assert_eq!(
        rx.decrypt_frame(&frame_4).expect("decrypt seq 4"),
        b"FRAME_FOUR"
    );
    assert!(matches!(
        rx.decrypt_frame(&frame_3),
        Err(CoreError::ReplayDetected {
            received: 3,
            last_accepted: 4
        })
    ));

    // seq = 0 frame rejected with InvalidSequenceNumber { seq: 0 }.
    let zero_seq = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id: Some(VALID_SESSION_ID.to_owned()),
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

    // Encrypt seq = 5 and test ciphertext, nonce, session_id AAD, seq AAD, and reflection attacks.
    let frame_5 = tx.encrypt_frame(b"FRAME_FIVE").expect("encrypt seq 5");

    let mut bad_ct = frame_5.clone();
    if let WirePayload::EncryptedFrame { ciphertext_b64, .. } = &mut bad_ct.payload {
        let mut raw = BASE64_STANDARD.decode(&*ciphertext_b64).expect("decode ct");
        raw[0] ^= 0x01;
        *ciphertext_b64 = BASE64_STANDARD.encode(raw);
    }
    assert!(matches!(
        rx.decrypt_frame(&bad_ct),
        Err(CoreError::AuthenticationFailed)
    ));

    let mut bad_nonce = frame_5.clone();
    if let WirePayload::EncryptedFrame { nonce_b64, .. } = &mut bad_nonce.payload {
        let mut raw = BASE64_STANDARD.decode(&*nonce_b64).expect("decode nonce");
        raw[0] ^= 0x01;
        *nonce_b64 = BASE64_STANDARD.encode(raw);
    }
    assert!(matches!(
        rx.decrypt_frame(&bad_nonce),
        Err(CoreError::AuthenticationFailed)
    ));

    let mut bad_sid = frame_5.clone();
    bad_sid.session_id = Some(OTHER_SESSION_ID.to_owned());
    assert!(matches!(
        rx.decrypt_frame(&bad_sid),
        Err(CoreError::AuthenticationFailed)
    ));

    let mut bad_seq = frame_5.clone();
    if let WirePayload::EncryptedFrame { seq, .. } = &mut bad_seq.payload {
        *seq += 10;
    }
    assert!(matches!(
        rx.decrypt_frame(&bad_seq),
        Err(CoreError::AuthenticationFailed)
    ));

    // Cross-direction reflection: sender feeding its own encrypted frame back into tx.decrypt_frame.
    assert!(matches!(
        tx.decrypt_frame(&frame_5),
        Err(CoreError::AuthenticationFailed)
    ));

    // Genuine frame still decrypts cleanly after all failed tampering checks.
    assert_eq!(
        rx.decrypt_frame(&frame_5).expect("genuine seq 5 succeeds"),
        b"FRAME_FIVE"
    );
}

#[test]
fn path_traversal_symlink_toctou_and_oversized_write_rejected() {
    let dir = TempDirGuard::new("fs_policy");

    // 1. Parent traversal rejected for both existing and destination authorization.
    let traversal_existing = dir.path.join("..").join("secret.env");
    assert!(matches!(
        AuthorizedPath::authorize_existing_file(traversal_existing),
        Err(CoreError::PathTraversalRejected)
    ));
    let traversal_dest = dir.path.join("..").join("out.env");
    assert!(matches!(
        AuthorizedPath::authorize_destination_file(traversal_dest),
        Err(CoreError::PathTraversalRejected)
    ));

    // 2. Directory targets rejected.
    assert!(matches!(
        AuthorizedPath::authorize_existing_file(dir.path.clone()),
        Err(CoreError::NonRegularFileRejected)
    ));
    assert!(matches!(
        AuthorizedPath::authorize_destination_file(dir.path.clone()),
        Err(CoreError::NonRegularFileRejected)
    ));

    // 3. Oversized existing file rejected.
    let huge_existing = dir.path.join("huge_existing.env");
    let mut file = File::create(&huge_existing).expect("create huge file");
    file.set_len(MAX_ENV_FILE_BYTES + 1)
        .expect("set oversized length");
    file.flush().expect("flush huge file");
    assert!(matches!(
        AuthorizedPath::authorize_existing_file(huge_existing),
        Err(CoreError::FileTooLarge { size, max })
            if size == MAX_ENV_FILE_BYTES + 1 && max == MAX_ENV_FILE_BYTES
    ));

    // 4. Oversized atomic write rejected without leaving temp files.
    let oversized_dest = dir.path.join("oversized_dest.env");
    let auth_oversized = AuthorizedPath::authorize_destination_file(oversized_dest.clone())
        .expect("authorize oversized dest");
    let oversized_payload = SecretString::new("A".repeat((MAX_ENV_FILE_BYTES + 1) as usize));
    assert!(matches!(
        write_env_atomic(&auth_oversized, &oversized_payload, true),
        Err(CoreError::FileTooLarge { size, max })
            if size == MAX_ENV_FILE_BYTES + 1 && max == MAX_ENV_FILE_BYTES
    ));
    assert!(!oversized_dest.exists());
    assert_eq!(count_temp_files(&dir.path), 0);

    // 5. Symlink target, TOCTOU swap, and symlink parent directory checks.
    let real_file = dir.path.join("real.env");
    fs::write(&real_file, b"REAL_KEY=untouched\n").expect("write real file");

    let link_file = dir.path.join("link.env");
    match create_file_symlink(&real_file, &link_file) {
        Ok(()) => {
            assert!(matches!(
                AuthorizedPath::authorize_existing_file(link_file.clone()),
                Err(CoreError::SymlinkRejected)
            ));
            assert!(matches!(
                AuthorizedPath::authorize_destination_file(link_file),
                Err(CoreError::SymlinkRejected)
            ));
        }
        Err(err) if is_symlink_privilege_unavailable(&err) => {}
        Err(err) => panic!("unexpected file symlink error: {err}"),
    }

    // TOCTOU swap: authorize absent target, replace with symlink, then attempt atomic write.
    let toctou_target = dir.path.join("toctou_target.env");
    let auth_toctou = AuthorizedPath::authorize_destination_file(toctou_target.clone())
        .expect("authorize absent toctou target");
    match create_file_symlink(&real_file, &toctou_target) {
        Ok(()) => {
            let err = write_env_atomic(&auth_toctou, &SecretString::new("HIJACK=1\n"), true)
                .expect_err("toctou symlink target must fail");
            assert!(matches!(err, CoreError::SymlinkRejected));
            assert_eq!(
                fs::read_to_string(&real_file).expect("read untouched real file"),
                "REAL_KEY=untouched\n"
            );
            assert_eq!(count_temp_files(&dir.path), 0);
        }
        Err(err) if is_symlink_privilege_unavailable(&err) => {}
        Err(err) => panic!("unexpected toctou symlink error: {err}"),
    }

    // Symlink parent directory rejected.
    let real_subdir = dir.path.join("real_subdir");
    fs::create_dir_all(&real_subdir).expect("create real subdir");
    let link_subdir = dir.path.join("link_subdir");
    match create_dir_symlink(&real_subdir, &link_subdir) {
        Ok(()) => {
            assert!(matches!(
                AuthorizedPath::authorize_destination_file(link_subdir.join("out.env")),
                Err(CoreError::SymlinkRejected)
            ));
        }
        Err(err) if is_symlink_privilege_unavailable(&err) => {}
        Err(err) => panic!("unexpected dir symlink error: {err}"),
    }

    assert_eq!(count_temp_files(&dir.path), 0);
}

#[test]
fn restrictive_permissions_verified_on_create_and_atomic_overwrite() {
    let dir = TempDirGuard::new("perms");
    let dest_path = dir.path.join(".env.local");

    let auth_create = AuthorizedPath::authorize_destination_file(dest_path.clone())
        .expect("authorize new destination");
    let initial_content = "DEMO_KEY=initial-placeholder\n";
    write_env_atomic(&auth_create, &SecretString::new(initial_content), false)
        .expect("initial atomic write");

    assert_eq!(
        fs::read_to_string(&dest_path).expect("read initial file"),
        initial_content
    );
    assert_eq!(count_temp_files(&dir.path), 0);
    assert_restrictive_permissions(auth_create.as_path());

    // Atomic overwrite must preserve content integrity, temp cleanup, and restrictive permissions.
    let auth_overwrite = AuthorizedPath::authorize_destination_file(dest_path.clone())
        .expect("authorize existing destination for overwrite");
    let updated_content = "DEMO_KEY=updated-placeholder\nSECOND_KEY=2\n";
    write_env_atomic(&auth_overwrite, &SecretString::new(updated_content), true)
        .expect("atomic overwrite");

    assert_eq!(
        fs::read_to_string(&dest_path).expect("read overwritten file"),
        updated_content
    );
    assert_eq!(count_temp_files(&dir.path), 0);
    assert_restrictive_permissions(auth_overwrite.as_path());
}

#[test]
fn leak_audit_redacts_secrets_and_local_paths_across_core_types() {
    const CANARY_SECRET: &str = "CANARY_SUPER_SECRET_994411";
    const CANARY_PASSPHRASE: &str = "CANARYPASS9944";
    const CANARY_PARENT_DIR: &str = "envdrop_canary_secret_parent_dir";

    let dir = TempDirGuard::new("leak_audit");
    let canary_parent = dir.path.join(CANARY_PARENT_DIR);
    fs::create_dir_all(&canary_parent).expect("create canary parent dir");

    let env_file = canary_parent.join(".env.canary");
    fs::write(&env_file, format!("CANARY_VAR={CANARY_SECRET}\n")).expect("write canary env file");

    let auth_existing = AuthorizedPath::authorize_existing_file(env_file.clone())
        .expect("authorize canary existing file");
    let auth_dest = AuthorizedPath::authorize_destination_file(canary_parent.join(".env.out"))
        .expect("authorize canary destination");
    let parsed_env = parse_env_file(&auth_existing).expect("parse canary env file");

    let secret_str = SecretString::new(CANARY_SECRET);
    let secret_entry = SecretEntry {
        key: String::from("CANARY_VAR"),
        value: SecretString::new(CANARY_SECRET),
        selected: true,
    };
    let transfer_pkg = TransferPackage::from_entries(std::slice::from_ref(&secret_entry))
        .expect("build transfer package");
    let invite =
        InviteCode::from_parts(VALID_SESSION_ID.to_owned(), CANARY_PASSPHRASE).expect("invite");
    let shareable_secret = invite.to_shareable_string();
    let qr_secret = invite.to_qr_uri();

    let (pake, _) = PakeHandshake::start(
        SessionRole::Sender,
        VALID_SESSION_ID.to_owned(),
        CANARY_PASSPHRASE,
    )
    .expect("start pake");
    let (secure_chan, _) = establish_channel_pair(CANARY_PASSPHRASE, CANARY_PASSPHRASE);

    let transfer_item = TransferItem {
        key: String::from("CANARY_VAR"),
        value: SecretString::new(CANARY_SECRET),
    };
    let transfer_bundle = InnerTransferMessage::TransferBundle {
        entries: vec![transfer_item.clone()],
    };
    let git_report = inspect_git_protection(&auth_dest);

    let err_file_too_large = CoreError::FileTooLarge {
        size: MAX_ENV_FILE_BYTES + 1,
        max: MAX_ENV_FILE_BYTES,
    };
    let err_invalid_payload = CoreError::InvalidTransferPayload;
    let err_perm_hardening = CoreError::PermissionHardeningFailed;
    let err_io_missing = AuthorizedPath::authorize_existing_file(canary_parent.join("absent.env"))
        .expect_err("absent file returns io error");
    let err_auth_failed = CoreError::AuthenticationFailed;

    let panic_msg_line = sanitized_panic_message(Some(99));
    let panic_msg_none = sanitized_panic_message(None);
    let log_redacted = redact_for_log(CANARY_SECRET);

    let samples: Vec<(&str, String)> = vec![
        ("SecretString Debug", format!("{secret_str:?}")),
        ("SecretString Display", format!("{secret_str}")),
        ("SecretEntry Debug", format!("{secret_entry:?}")),
        ("ParsedEnv Debug", format!("{parsed_env:?}")),
        ("TransferPackage Debug", format!("{transfer_pkg:?}")),
        ("InviteCode Debug", format!("{invite:?}")),
        (
            "InviteCode shareable Debug",
            format!("{shareable_secret:?}"),
        ),
        (
            "InviteCode shareable Display",
            format!("{shareable_secret}"),
        ),
        ("InviteCode qr Debug", format!("{qr_secret:?}")),
        ("InviteCode qr Display", format!("{qr_secret}")),
        ("PakeHandshake Debug", format!("{pake:?}")),
        ("SecureChannel Debug", format!("{secure_chan:?}")),
        ("TransferItem Debug", format!("{transfer_item:?}")),
        ("TransferBundle Debug", format!("{transfer_bundle:?}")),
        (
            "AuthorizedPath existing Debug",
            format!("{auth_existing:?}"),
        ),
        (
            "AuthorizedPath existing display_name",
            auth_existing.display_name(),
        ),
        ("AuthorizedPath dest Debug", format!("{auth_dest:?}")),
        ("AuthorizedPath dest display_name", auth_dest.display_name()),
        ("GitProtectionReport Debug", format!("{git_report:?}")),
        ("GitProtectionReport message", git_report.message.to_owned()),
        (
            "CoreError::FileTooLarge Debug",
            format!("{err_file_too_large:?}"),
        ),
        (
            "CoreError::FileTooLarge Display",
            format!("{err_file_too_large}"),
        ),
        (
            "CoreError::InvalidTransferPayload Debug",
            format!("{err_invalid_payload:?}"),
        ),
        (
            "CoreError::InvalidTransferPayload Display",
            format!("{err_invalid_payload}"),
        ),
        (
            "CoreError::PermissionHardeningFailed Debug",
            format!("{err_perm_hardening:?}"),
        ),
        (
            "CoreError::PermissionHardeningFailed Display",
            format!("{err_perm_hardening}"),
        ),
        ("CoreError::Io Debug", format!("{err_io_missing:?}")),
        ("CoreError::Io Display", format!("{err_io_missing}")),
        (
            "CoreError::AuthenticationFailed Debug",
            format!("{err_auth_failed:?}"),
        ),
        (
            "CoreError::AuthenticationFailed Display",
            format!("{err_auth_failed}"),
        ),
        ("sanitized_panic_message(Some(99))", panic_msg_line),
        ("sanitized_panic_message(None)", panic_msg_none),
        ("redact_for_log", log_redacted.to_owned()),
    ];

    for (label, rendered) in samples {
        assert!(
            !rendered.contains(CANARY_SECRET),
            "{label} leaked CANARY_SECRET: {rendered}"
        );
        assert!(
            !rendered.contains(CANARY_PASSPHRASE),
            "{label} leaked CANARY_PASSPHRASE: {rendered}"
        );
        assert!(
            !rendered.contains(CANARY_PARENT_DIR),
            "{label} leaked CANARY_PARENT_DIR: {rendered}"
        );
    }
}
