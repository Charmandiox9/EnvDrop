//! End-to-end encrypted `.env` transfer, Git protection, merge, and atomic write integration tests.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use envdrop_core::crypto::{PakeHandshake, SecureChannel};
use envdrop_core::env_parser::parse_env_file;
use envdrop_core::error::CoreError;
use envdrop_core::git_protect::{GitProtectionStatus, inspect_git_protection};
use envdrop_core::invite::InviteCode;
use envdrop_core::limits::PROTOCOL_VERSION;
use envdrop_core::merge::{
    ConflictResolution, MergeMode, apply_merge, build_merge_preview, existing_keys_from_entries,
    serialize_env_entries,
};
use envdrop_core::package::TransferPackage;
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::{SessionRole, WireEnvelope, WirePayload};
use envdrop_core::safe_write::write_env_atomic;
use envdrop_core::secret::{SecretEntry, SecretString};
use envdrop_core::transfer::{
    InnerTransferMessage, TransferItem, bundle_from_package, decode_transfer_message,
    encode_transfer_message, manifest_from_package, validate_bundle_matches_manifest,
};
use envdrop_relay::config::RelayConfig;
use envdrop_relay::{RelayState, serve_on_listener};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type WsClient = WebSocketStream<MaybeTlsStream<TcpStream>>;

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
            "envdrop_e2e_transfer_{label}_{}_{}_{}",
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

struct TestServer {
    addr: SocketAddr,
    state: Arc<RelayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<std::io::Result<()>>,
}

impl TestServer {
    async fn start(mut config: RelayConfig) -> Self {
        config.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = TcpListener::bind(config.bind_addr)
            .await
            .expect("bind ephemeral test port");
        let addr = listener.local_addr().expect("read bound local addr");
        let state = Arc::new(RelayState::new(config));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let serve_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            serve_on_listener(listener, serve_state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.addr)
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .expect("server shutdown timed out")
            .expect("server task panicked");
        assert!(res.is_ok(), "server returned error on shutdown: {res:?}");
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("fixtures")
        .join(name)
}

fn git_ok(repo: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000);
    }

    let out = cmd.output().expect("execute git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn send_envelope(ws: &mut WsClient, envelope: &WireEnvelope) {
    let json = serde_json::to_string(envelope).expect("serialize wire envelope");
    ws.send(Message::Text(json.into()))
        .await
        .expect("send ws text frame");
}

async fn recv_raw_text(ws: &mut WsClient) -> String {
    let deadline = Duration::from_secs(3);
    loop {
        let next = tokio::time::timeout(deadline, ws.next())
            .await
            .expect("timed out waiting for ws frame")
            .expect("ws stream ended unexpectedly")
            .expect("ws frame error");

        match next {
            Message::Text(text) => return text.to_string(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected non-text ws frame: {other:?}"),
        }
    }
}

async fn recv_envelope(ws: &mut WsClient) -> WireEnvelope {
    let text = recv_raw_text(ws).await;
    serde_json::from_str(&text).expect("parse wire envelope json")
}

async fn establish_verified_channels(
    server: &TestServer,
) -> (String, WsClient, WsClient, SecureChannel, SecureChannel) {
    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: None,
            payload: WirePayload::CreateSession,
        },
    )
    .await;

    let created = recv_envelope(&mut sender).await;
    let session_id = match created.payload {
        WirePayload::SessionCreated { session_id, .. } => session_id,
        other => panic!("expected SessionCreated, got {other:?}"),
    };

    let tx_invite = InviteCode::generate(session_id.clone()).expect("generate invite");
    let shareable = tx_invite.to_shareable_string();
    let rx_invite = InviteCode::parse(shareable.expose_secret()).expect("parse invite");

    let (mut receiver, _) = connect_async(server.ws_url())
        .await
        .expect("connect receiver");

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::JoinSession {
                session_id: session_id.clone(),
            },
        },
    )
    .await;

    assert_eq!(
        recv_envelope(&mut sender).await.payload,
        WirePayload::PeerJoined
    );
    assert_eq!(
        recv_envelope(&mut receiver).await.payload,
        WirePayload::PeerJoined
    );

    let (tx_pake, tx_outbound) = PakeHandshake::start(
        SessionRole::Sender,
        session_id.clone(),
        tx_invite.expose_passphrase(),
    )
    .expect("start sender pake");
    let (rx_pake, rx_outbound) = PakeHandshake::start(
        SessionRole::Receiver,
        session_id.clone(),
        rx_invite.expose_passphrase(),
    )
    .expect("start receiver pake");

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&tx_outbound),
            },
        },
    )
    .await;
    let rx_in = recv_envelope(&mut receiver).await;
    let rx_pake_bytes = match rx_in.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode sender pake"),
        other => panic!("expected PakeMessage, got {other:?}"),
    };

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&rx_outbound),
            },
        },
    )
    .await;
    let tx_in = recv_envelope(&mut sender).await;
    let tx_pake_bytes = match tx_in.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode receiver pake"),
        other => panic!("expected PakeMessage, got {other:?}"),
    };

    let mut tx_channel = tx_pake.finish(&tx_pake_bytes).expect("finish sender pake");
    let mut rx_channel = rx_pake
        .finish(&rx_pake_bytes)
        .expect("finish receiver pake");
    assert_eq!(tx_channel.sas(), rx_channel.sas());

    let tx_kc = tx_channel.encrypt_key_confirm().expect("tx key confirm");
    send_envelope(&mut sender, &tx_kc).await;
    let rx_kc_in = recv_envelope(&mut receiver).await;
    rx_channel
        .verify_key_confirm(&rx_kc_in)
        .expect("verify tx key confirm");

    let rx_kc = rx_channel.encrypt_key_confirm().expect("rx key confirm");
    send_envelope(&mut receiver, &rx_kc).await;
    let tx_kc_in = recv_envelope(&mut sender).await;
    tx_channel
        .verify_key_confirm(&tx_kc_in)
        .expect("verify rx key confirm");

    let sas_ok = b"envdrop-v1-sas-ok";
    let tx_sas_ok = tx_channel.encrypt_frame(sas_ok).expect("encrypt tx sas ok");
    send_envelope(&mut sender, &tx_sas_ok).await;
    let rx_sas_in = recv_envelope(&mut receiver).await;
    assert_eq!(
        rx_channel
            .decrypt_frame(&rx_sas_in)
            .expect("decrypt tx sas ok"),
        sas_ok
    );

    let rx_sas_ok = rx_channel.encrypt_frame(sas_ok).expect("encrypt rx sas ok");
    send_envelope(&mut receiver, &rx_sas_ok).await;
    let tx_sas_in = recv_envelope(&mut sender).await;
    assert_eq!(
        tx_channel
            .decrypt_frame(&tx_sas_in)
            .expect("decrypt rx sas ok"),
        sas_ok
    );

    (session_id, sender, receiver, tx_channel, rx_channel)
}

#[tokio::test]
async fn e2e_manifest_approval_bundle_merge_and_atomic_write_through_relay() {
    let server = TestServer::start(RelayConfig::default()).await;
    let (session_id, mut sender, mut receiver, mut tx_channel, mut rx_channel) =
        establish_verified_channels(&server).await;

    let sample_auth = AuthorizedPath::authorize_existing_file(fixture_path("sample.env"))
        .expect("authorize sample.env");
    let mut sender_entries = parse_env_file(&sample_auth)
        .expect("parse sample.env")
        .entries;
    for entry in &mut sender_entries {
        if entry.key == "DEMO_EXCLUDED_KEY" {
            entry.selected = false;
        }
    }
    let package = TransferPackage::from_entries(&sender_entries).expect("build transfer package");

    let repo_dir = TempDirGuard::new("dest_repo");
    git_ok(&repo_dir.path, &["init"]);
    fs::write(repo_dir.path.join(".gitignore"), ".env.local\n").expect("write .gitignore");
    let dest_path = repo_dir.path.join(".env.local");
    fs::copy(fixture_path("sample-conflict.env"), &dest_path).expect("seed .env.local");

    let manifest_msg = manifest_from_package(&package).expect("build manifest");
    let manifest_bytes = encode_transfer_message(&manifest_msg).expect("encode manifest");
    let manifest_env = tx_channel
        .encrypt_frame(&manifest_bytes)
        .expect("encrypt manifest");
    send_envelope(&mut sender, &manifest_env).await;

    let raw_manifest_wire = recv_raw_text(&mut receiver).await;
    assert!(!raw_manifest_wire.contains("DUMMY_DATABASE_URL"));
    assert!(!raw_manifest_wire.contains("demo_pass"));
    let manifest_wire: WireEnvelope =
        serde_json::from_str(&raw_manifest_wire).expect("parse manifest wire");
    let mut manifest_plain = rx_channel
        .decrypt_frame(&manifest_wire)
        .expect("decrypt manifest");
    let manifest_keys = match decode_transfer_message(&mut manifest_plain).expect("decode manifest")
    {
        InnerTransferMessage::Manifest { keys } => keys,
        other => panic!("expected Manifest, got {other:?}"),
    };
    assert!(!manifest_keys.iter().any(|k| k == "DEMO_EXCLUDED_KEY"));

    let dest_auth = AuthorizedPath::authorize_destination_file(dest_path.clone())
        .expect("authorize destination");
    let git_report = inspect_git_protection(&dest_auth);
    assert_eq!(git_report.status, GitProtectionStatus::IgnoredByGit);
    assert!(!git_report.is_warning());

    let existing_auth =
        AuthorizedPath::authorize_existing_file(dest_path.clone()).expect("authorize existing");
    let existing_entries = parse_env_file(&existing_auth)
        .expect("parse existing .env.local")
        .entries;
    let existing_keys = existing_keys_from_entries(&existing_entries);
    let preview = build_merge_preview(&existing_keys, &manifest_keys, true);
    assert_eq!(
        preview.conflict_keys,
        vec!["DUMMY_DATABASE_URL", "DEMO_JWT_SECRET", "DEMO_APP_PORT"]
    );
    assert_eq!(
        preview.new_keys,
        vec!["DEMO_REDIS_URL", "DEMO_FEATURE_FLAG"]
    );
    assert_eq!(preview.kept_local_keys, vec!["DEMO_LOCAL_ONLY_VAR"]);

    let approved_bytes =
        encode_transfer_message(&InnerTransferMessage::ReceiverApproved).expect("encode approval");
    let approved_env = rx_channel
        .encrypt_frame(&approved_bytes)
        .expect("encrypt approval");
    send_envelope(&mut receiver, &approved_env).await;

    let approved_wire = recv_envelope(&mut sender).await;
    let mut approved_plain = tx_channel
        .decrypt_frame(&approved_wire)
        .expect("decrypt approval");
    assert!(matches!(
        decode_transfer_message(&mut approved_plain).expect("decode approval"),
        InnerTransferMessage::ReceiverApproved
    ));

    let bundle_msg = bundle_from_package(&package).expect("build bundle");
    let bundle_bytes = encode_transfer_message(&bundle_msg).expect("encode bundle");
    let bundle_env = tx_channel
        .encrypt_frame(&bundle_bytes)
        .expect("encrypt bundle");
    send_envelope(&mut sender, &bundle_env).await;

    let raw_bundle_wire = recv_raw_text(&mut receiver).await;
    assert!(!raw_bundle_wire.contains("demo_pass"));
    assert!(!raw_bundle_wire.contains("placeholder-jwt-signing-secret-for-tests"));
    assert!(!raw_bundle_wire.contains("placeholder-excluded-value-not-real"));

    let bundle_wire: WireEnvelope =
        serde_json::from_str(&raw_bundle_wire).expect("parse bundle wire");
    let mut bundle_plain = rx_channel
        .decrypt_frame(&bundle_wire)
        .expect("decrypt bundle");
    let bundle_entries = match decode_transfer_message(&mut bundle_plain).expect("decode bundle") {
        InnerTransferMessage::TransferBundle { entries } => entries,
        other => panic!("expected TransferBundle, got {other:?}"),
    };

    validate_bundle_matches_manifest(&manifest_keys, &bundle_entries)
        .expect("bundle matches manifest");

    let incoming_entries: Vec<SecretEntry> = bundle_entries
        .into_iter()
        .map(TransferItem::into_secret_entry)
        .collect();
    let mut resolutions = BTreeMap::new();
    resolutions.insert(String::from("DEMO_APP_PORT"), ConflictResolution::KeepLocal);

    let merged = apply_merge(
        MergeMode::Combine,
        true,
        &existing_entries,
        &incoming_entries,
        &resolutions,
    )
    .expect("apply combine merge");
    let serialized = serialize_env_entries(&merged).expect("serialize merged .env");
    write_env_atomic(&dest_auth, &serialized, true).expect("atomic write merged .env.local");

    let ack_bytes = encode_transfer_message(&InnerTransferMessage::TransferAck {
        applied_count: merged.len(),
    })
    .expect("encode transfer ack");
    let ack_env = rx_channel.encrypt_frame(&ack_bytes).expect("encrypt ack");
    send_envelope(&mut receiver, &ack_env).await;

    let ack_wire = recv_envelope(&mut sender).await;
    let mut ack_plain = tx_channel.decrypt_frame(&ack_wire).expect("decrypt ack");
    assert!(matches!(
        decode_transfer_message(&mut ack_plain).expect("decode ack"),
        InnerTransferMessage::TransferAck { applied_count } if applied_count == merged.len()
    ));

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("transfer_completed"),
            },
        },
    )
    .await;
    let closed = recv_envelope(&mut receiver).await;
    assert_eq!(
        closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("transfer_completed"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 0);

    let persisted_auth =
        AuthorizedPath::authorize_existing_file(dest_path).expect("reopen persisted .env.local");
    let persisted = parse_env_file(&persisted_auth).expect("parse persisted .env.local");
    let persisted_map: BTreeMap<&str, &str> = persisted
        .entries
        .iter()
        .map(|e| (e.key.as_str(), e.value.expose_secret()))
        .collect();

    assert_eq!(persisted_map.get("DEMO_APP_PORT"), Some(&"9090"));
    assert_eq!(
        persisted_map.get("DUMMY_DATABASE_URL"),
        Some(&"postgres://demo_user:demo_pass@localhost:5432/envdrop_demo")
    );
    assert_eq!(
        persisted_map.get("DEMO_LOCAL_ONLY_VAR"),
        Some(&"kept-during-merge")
    );
    assert!(!persisted_map.contains_key("DEMO_EXCLUDED_KEY"));

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}

#[tokio::test]
async fn e2e_rejects_smuggled_bundle_key_not_present_in_manifest() {
    let server = TestServer::start(RelayConfig::default()).await;
    let (session_id, mut sender, mut receiver, mut tx_channel, mut rx_channel) =
        establish_verified_channels(&server).await;

    let manifest_bytes = encode_transfer_message(&InnerTransferMessage::Manifest {
        keys: vec![String::from("APP_PORT")],
    })
    .expect("encode manifest");
    let manifest_env = tx_channel
        .encrypt_frame(&manifest_bytes)
        .expect("encrypt manifest");
    send_envelope(&mut sender, &manifest_env).await;

    let manifest_wire = recv_envelope(&mut receiver).await;
    let mut manifest_plain = rx_channel
        .decrypt_frame(&manifest_wire)
        .expect("decrypt manifest");
    let manifest_keys = match decode_transfer_message(&mut manifest_plain).expect("decode manifest")
    {
        InnerTransferMessage::Manifest { keys } => keys,
        other => panic!("expected Manifest, got {other:?}"),
    };

    let smuggled_bundle = InnerTransferMessage::TransferBundle {
        entries: vec![TransferItem {
            key: String::from("SMUGGLED_ADMIN_KEY"),
            value: SecretString::new("forged-value"),
        }],
    };
    let bundle_bytes = encode_transfer_message(&smuggled_bundle).expect("encode smuggled bundle");
    let bundle_env = tx_channel
        .encrypt_frame(&bundle_bytes)
        .expect("encrypt smuggled bundle");
    send_envelope(&mut sender, &bundle_env).await;

    let bundle_wire = recv_envelope(&mut receiver).await;
    let mut bundle_plain = rx_channel
        .decrypt_frame(&bundle_wire)
        .expect("decrypt smuggled bundle");
    let bundle_entries = match decode_transfer_message(&mut bundle_plain).expect("decode bundle") {
        InnerTransferMessage::TransferBundle { entries } => entries,
        other => panic!("expected TransferBundle, got {other:?}"),
    };

    let err = validate_bundle_matches_manifest(&manifest_keys, &bundle_entries)
        .expect_err("smuggled key must be rejected against manifest");
    assert!(matches!(err, CoreError::InvalidTransferPayload));

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("manifest_mismatch"),
            },
        },
    )
    .await;
    let _ = recv_envelope(&mut sender).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}
