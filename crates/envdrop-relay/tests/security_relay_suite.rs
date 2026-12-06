//! Phase 6 threat-model security integration test suite for `envdrop-relay`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use envdrop_core::crypto::{PakeHandshake, SecureChannel};
use envdrop_core::error::CoreError;
use envdrop_core::limits::{MAX_PAKE_ATTEMPTS, PROTOCOL_VERSION};
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::{SessionRole, WireEnvelope, WirePayload};
use envdrop_core::safe_write::write_env_atomic;
use envdrop_core::secret::SecretString;
use envdrop_core::transfer::{
    InnerTransferMessage, TransferItem, decode_transfer_message, encode_transfer_message,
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
            "envdrop_relay_sec_{label}_{}_{}_{}",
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

async fn recv_envelope_recorded(ws: &mut WsClient, recorded: &mut Vec<String>) -> WireEnvelope {
    let text = recv_raw_text(ws).await;
    recorded.push(text.clone());
    serde_json::from_str(&text).expect("parse wire envelope json")
}

async fn recv_envelope(ws: &mut WsClient) -> WireEnvelope {
    let text = recv_raw_text(ws).await;
    serde_json::from_str(&text).expect("parse wire envelope json")
}

async fn assert_ws_closed(ws: &mut WsClient) {
    let deadline = Duration::from_secs(2);
    loop {
        let next = tokio::time::timeout(deadline, ws.next())
            .await
            .expect("timed out waiting for ws close");
        match next {
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(other)) => panic!("expected ws close, got unexpected frame: {other:?}"),
        }
    }
}

async fn wait_for_zero_rooms(state: &RelayState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while state.rooms.active_room_count() > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for active_room_count() to drop to 0"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn create_and_join_room(
    server: &TestServer,
    recorded: &mut Vec<String>,
) -> (String, WsClient, WsClient) {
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

    let created = recv_envelope_recorded(&mut sender, recorded).await;
    let session_id = match created.payload {
        WirePayload::SessionCreated { session_id, .. } => session_id,
        other => panic!("expected SessionCreated, got {other:?}"),
    };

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
        recv_envelope_recorded(&mut sender, recorded).await.payload,
        WirePayload::PeerJoined
    );
    assert_eq!(
        recv_envelope_recorded(&mut receiver, recorded)
            .await
            .payload,
        WirePayload::PeerJoined
    );

    (session_id, sender, receiver)
}

async fn run_pake_and_key_confirm(
    sender: &mut WsClient,
    receiver: &mut WsClient,
    session_id: &str,
    tx_passphrase: &str,
    rx_passphrase: &str,
    recorded: &mut Vec<String>,
) -> (SecureChannel, SecureChannel) {
    let (tx_pake, tx_outbound) =
        PakeHandshake::start(SessionRole::Sender, session_id.to_owned(), tx_passphrase)
            .expect("start sender pake");
    let (rx_pake, rx_outbound) =
        PakeHandshake::start(SessionRole::Receiver, session_id.to_owned(), rx_passphrase)
            .expect("start receiver pake");

    send_envelope(
        sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.to_owned()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&tx_outbound),
            },
        },
    )
    .await;
    let rx_in = recv_envelope_recorded(receiver, recorded).await;
    let rx_pake_bytes = match rx_in.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode sender pake"),
        other => panic!("expected PakeMessage, got {other:?}"),
    };

    send_envelope(
        receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.to_owned()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&rx_outbound),
            },
        },
    )
    .await;
    let tx_in = recv_envelope_recorded(sender, recorded).await;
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
    send_envelope(sender, &tx_kc).await;
    let rx_kc_in = recv_envelope_recorded(receiver, recorded).await;
    rx_channel
        .verify_key_confirm(&rx_kc_in)
        .expect("verify tx key confirm");

    let rx_kc = rx_channel.encrypt_key_confirm().expect("rx key confirm");
    send_envelope(receiver, &rx_kc).await;
    let tx_kc_in = recv_envelope_recorded(sender, recorded).await;
    tx_channel
        .verify_key_confirm(&tx_kc_in)
        .expect("verify rx key confirm");

    (tx_channel, rx_channel)
}

#[tokio::test]
async fn relay_pake_flood_triggers_lockout_and_destroys_room() {
    let config = RelayConfig {
        max_pake_messages_per_session: u32::from(MAX_PAKE_ATTEMPTS),
        ..RelayConfig::default()
    };
    let server = TestServer::start(config).await;
    let mut recorded = Vec::new();
    let (session_id, mut sender, mut receiver) = create_and_join_room(&server, &mut recorded).await;
    assert_eq!(server.state.rooms.active_room_count(), 1);

    // First MAX_PAKE_ATTEMPTS PAKE messages are forwarded; the (MAX_PAKE_ATTEMPTS + 1)-th locks out and tears down the room.
    for idx in 0..MAX_PAKE_ATTEMPTS {
        let pake = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(format!("pake-flood-{idx}").as_bytes()),
            },
        };
        send_envelope(&mut receiver, &pake).await;
        let forwarded = recv_envelope(&mut sender).await;
        assert_eq!(forwarded.payload, pake.payload);
    }

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(b"pake-flood-overflow"),
            },
        },
    )
    .await;

    let sender_closed = recv_envelope(&mut sender).await;
    assert_eq!(
        sender_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("pake_limit_exceeded"),
        }
    );

    let receiver_closed = recv_envelope(&mut receiver).await;
    assert_eq!(
        receiver_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("pake_limit_exceeded"),
        }
    );

    assert_ws_closed(&mut sender).await;
    assert_ws_closed(&mut receiver).await;
    wait_for_zero_rooms(&server.state).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);

    server.stop().await;
}

#[tokio::test]
async fn relay_mitm_pake_substitution_detected_by_mismatched_sas() {
    let server = TestServer::start(RelayConfig::default()).await;
    let mut recorded = Vec::new();

    // Leg 1: Victim Sender <-> MITM over live relay room 1.
    let (sid_1, mut sender, mut mitm_leg1) = create_and_join_room(&server, &mut recorded).await;
    // Leg 2: MITM <-> Victim Receiver over live relay room 2.
    let (sid_2, mut mitm_leg2, mut receiver) = create_and_join_room(&server, &mut recorded).await;
    assert_eq!(server.state.rooms.active_room_count(), 2);

    let valid_passphrase = "REAL-INVITE-CODE-2468";
    let attacker_guess = "MITM-GUESS-CODE-1357";

    let (tx_pake, tx_outbound) =
        PakeHandshake::start(SessionRole::Sender, sid_1.clone(), valid_passphrase)
            .expect("start sender pake");
    let (mitm_pake_1, mitm_out_1) =
        PakeHandshake::start(SessionRole::Receiver, sid_1.clone(), attacker_guess)
            .expect("start mitm leg 1 pake");

    let (mitm_pake_2, mitm_out_2) =
        PakeHandshake::start(SessionRole::Sender, sid_2.clone(), attacker_guess)
            .expect("start mitm leg 2 pake");
    let (rx_pake, rx_outbound) =
        PakeHandshake::start(SessionRole::Receiver, sid_2.clone(), valid_passphrase)
            .expect("start receiver pake");

    // Exchange PAKE messages in room 1 via live relay.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_1.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&tx_outbound),
            },
        },
    )
    .await;
    let mitm_in_1 = match recv_envelope(&mut mitm_leg1).await.payload {
        WirePayload::PakeMessage { data_b64 } => {
            BASE64_STANDARD.decode(data_b64).expect("decode leg 1 pake")
        }
        other => panic!("expected PakeMessage on mitm leg 1, got {other:?}"),
    };

    send_envelope(
        &mut mitm_leg1,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_1.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&mitm_out_1),
            },
        },
    )
    .await;
    let tx_in = match recv_envelope(&mut sender).await.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode sender pake"),
        other => panic!("expected PakeMessage on sender, got {other:?}"),
    };

    // Exchange PAKE messages in room 2 via live relay.
    send_envelope(
        &mut mitm_leg2,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_2.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&mitm_out_2),
            },
        },
    )
    .await;
    let rx_in = match recv_envelope(&mut receiver).await.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode receiver pake"),
        other => panic!("expected PakeMessage on receiver, got {other:?}"),
    };

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_2.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: BASE64_STANDARD.encode(&rx_outbound),
            },
        },
    )
    .await;
    let mitm_in_2 = match recv_envelope(&mut mitm_leg2).await.payload {
        WirePayload::PakeMessage { data_b64 } => {
            BASE64_STANDARD.decode(data_b64).expect("decode leg 2 pake")
        }
        other => panic!("expected PakeMessage on mitm leg 2, got {other:?}"),
    };

    let mut sender_channel = tx_pake.finish(&tx_in).expect("finish sender pake");
    let mut mitm_chan_1 = mitm_pake_1.finish(&mitm_in_1).expect("finish mitm 1");
    let mitm_chan_2 = mitm_pake_2.finish(&mitm_in_2).expect("finish mitm 2");
    let receiver_channel = rx_pake.finish(&rx_in).expect("finish receiver pake");

    // Visual SAS comparison detects the MITM substitution before any manifest or values are sent.
    assert_ne!(
        sender_channel.sas().display_combined(),
        receiver_channel.sas().display_combined()
    );
    assert_ne!(
        sender_channel.sas().display_combined(),
        mitm_chan_1.sas().display_combined()
    );
    assert_ne!(
        mitm_chan_2.sas().display_combined(),
        receiver_channel.sas().display_combined()
    );

    // Key confirmation across leg 1 also fails cryptographically because MITM lacks the passphrase.
    let tx_kc = sender_channel
        .encrypt_key_confirm()
        .expect("tx key confirm");
    send_envelope(&mut sender, &tx_kc).await;
    let mitm_kc_in = recv_envelope(&mut mitm_leg1).await;
    assert!(matches!(
        mitm_chan_1.verify_key_confirm(&mitm_kc_in),
        Err(CoreError::AuthenticationFailed)
    ));

    // Abort both rooms cleanly before any manifest or secret bundle is transmitted.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_1),
            payload: WirePayload::SessionClosed {
                reason: String::from("sas_mismatch"),
            },
        },
    )
    .await;
    let _ = recv_envelope(&mut mitm_leg1).await;

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(sid_2),
            payload: WirePayload::SessionClosed {
                reason: String::from("sas_mismatch"),
            },
        },
    )
    .await;
    let _ = recv_envelope(&mut mitm_leg2).await;

    wait_for_zero_rooms(&server.state).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);
    server.stop().await;
}

#[tokio::test]
async fn relay_in_flight_ciphertext_nonce_and_aad_tampering_aborts_decryption() {
    let server = TestServer::start(RelayConfig::default()).await;
    let mut recorded = Vec::new();
    let (session_id, mut sender, mut receiver) = create_and_join_room(&server, &mut recorded).await;

    let passphrase = "SECURE-TRANSFER-CODE-42";
    let (mut tx_channel, mut rx_channel) = run_pake_and_key_confirm(
        &mut sender,
        &mut receiver,
        &session_id,
        passphrase,
        passphrase,
        &mut recorded,
    )
    .await;

    let bundle = InnerTransferMessage::TransferBundle {
        entries: vec![TransferItem {
            key: String::from("CANARY_TRANSFER_KEY"),
            value: SecretString::new("CANARY_TRANSFER_VAL_123"),
        }],
    };
    let bundle_bytes = encode_transfer_message(&bundle).expect("encode bundle");
    let bundle_env = tx_channel
        .encrypt_frame(&bundle_bytes)
        .expect("encrypt transfer bundle");

    send_envelope(&mut sender, &bundle_env).await;
    let received_env = recv_envelope(&mut receiver).await;

    // 1. 1-bit ciphertext flip.
    let mut bad_ct = received_env.clone();
    if let WirePayload::EncryptedFrame { ciphertext_b64, .. } = &mut bad_ct.payload {
        let mut raw = BASE64_STANDARD.decode(&*ciphertext_b64).expect("decode ct");
        raw[0] ^= 0x01;
        *ciphertext_b64 = BASE64_STANDARD.encode(raw);
    }
    assert!(matches!(
        rx_channel.decrypt_frame(&bad_ct),
        Err(CoreError::AuthenticationFailed)
    ));

    // 2. 1-bit nonce flip.
    let mut bad_nonce = received_env.clone();
    if let WirePayload::EncryptedFrame { nonce_b64, .. } = &mut bad_nonce.payload {
        let mut raw = BASE64_STANDARD.decode(&*nonce_b64).expect("decode nonce");
        raw[0] ^= 0x01;
        *nonce_b64 = BASE64_STANDARD.encode(raw);
    }
    assert!(matches!(
        rx_channel.decrypt_frame(&bad_nonce),
        Err(CoreError::AuthenticationFailed)
    ));

    // 3. seq + 1 AAD tampering.
    let mut bad_seq = received_env.clone();
    if let WirePayload::EncryptedFrame { seq, .. } = &mut bad_seq.payload {
        *seq += 1;
    }
    assert!(matches!(
        rx_channel.decrypt_frame(&bad_seq),
        Err(CoreError::AuthenticationFailed)
    ));

    // 4. Mutated session_id AAD tampering.
    let alt_sid = if session_id == "fedcba9876543210fedcba9876543210" {
        String::from("0123456789abcdef0123456789abcdef")
    } else {
        String::from("fedcba9876543210fedcba9876543210")
    };
    let mut bad_sid = received_env.clone();
    bad_sid.session_id = Some(alt_sid);
    assert!(matches!(
        rx_channel.decrypt_frame(&bad_sid),
        Err(CoreError::AuthenticationFailed)
    ));

    // Untampered frame still decrypts cleanly because none of the tampered copies advanced last_rx_seq.
    let mut decrypted_plain = rx_channel
        .decrypt_frame(&received_env)
        .expect("untampered frame decrypts validly");
    let decoded = decode_transfer_message(&mut decrypted_plain).expect("decode bundle");
    match decoded {
        InnerTransferMessage::TransferBundle { entries } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].key, "CANARY_TRANSFER_KEY");
            assert_eq!(entries[0].value.expose_secret(), "CANARY_TRANSFER_VAL_123");
        }
        other => panic!("expected TransferBundle, got {other:?}"),
    }

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("test_complete"),
            },
        },
    )
    .await;
    let _ = recv_envelope(&mut receiver).await;
    wait_for_zero_rooms(&server.state).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}

#[tokio::test]
async fn relay_zero_leak_audit_of_wire_traffic_and_room_state() {
    const CANARY_VALUE: &str = "CANARY_RELAY_VALUE_883322";
    const CANARY_KEY: &str = "CANARY_KEY_NAME";
    const CANARY_PASSPHRASE: &str = "CANARYPASS8833";
    const CANARY_LOCAL_DIR: &str = "envdrop_canary_relay_local_dir";

    let dir = TempDirGuard::new("zero_leak");
    let local_dir = dir.path.join(CANARY_LOCAL_DIR);
    fs::create_dir_all(&local_dir).expect("create canary local dir");
    let dest_path = local_dir.join(".env.local");
    let dest_auth =
        AuthorizedPath::authorize_destination_file(dest_path.clone()).expect("authorize dest");

    let server = TestServer::start(RelayConfig::default()).await;
    let mut observed_wire_frames = Vec::new();
    let (session_id, mut sender, mut receiver) =
        create_and_join_room(&server, &mut observed_wire_frames).await;

    let (mut tx_channel, mut rx_channel) = run_pake_and_key_confirm(
        &mut sender,
        &mut receiver,
        &session_id,
        CANARY_PASSPHRASE,
        CANARY_PASSPHRASE,
        &mut observed_wire_frames,
    )
    .await;

    // 1. Manifest.
    let manifest_bytes = encode_transfer_message(&InnerTransferMessage::Manifest {
        keys: vec![String::from(CANARY_KEY)],
    })
    .expect("encode manifest");
    let manifest_env = tx_channel
        .encrypt_frame(&manifest_bytes)
        .expect("encrypt manifest");
    send_envelope(&mut sender, &manifest_env).await;
    let manifest_wire = recv_envelope_recorded(&mut receiver, &mut observed_wire_frames).await;
    let mut manifest_plain = rx_channel
        .decrypt_frame(&manifest_wire)
        .expect("decrypt manifest");
    assert!(matches!(
        decode_transfer_message(&mut manifest_plain).expect("decode manifest"),
        InnerTransferMessage::Manifest { keys } if keys == vec![String::from(CANARY_KEY)]
    ));

    // 2. ReceiverApproved.
    let approved_bytes =
        encode_transfer_message(&InnerTransferMessage::ReceiverApproved).expect("encode approval");
    let approved_env = rx_channel
        .encrypt_frame(&approved_bytes)
        .expect("encrypt approval");
    send_envelope(&mut receiver, &approved_env).await;
    let approved_wire = recv_envelope_recorded(&mut sender, &mut observed_wire_frames).await;
    let mut approved_plain = tx_channel
        .decrypt_frame(&approved_wire)
        .expect("decrypt approval");
    assert!(matches!(
        decode_transfer_message(&mut approved_plain).expect("decode approval"),
        InnerTransferMessage::ReceiverApproved
    ));

    // 3. TransferBundle.
    let bundle_bytes = encode_transfer_message(&InnerTransferMessage::TransferBundle {
        entries: vec![TransferItem {
            key: String::from(CANARY_KEY),
            value: SecretString::new(CANARY_VALUE),
        }],
    })
    .expect("encode bundle");
    let bundle_env = tx_channel
        .encrypt_frame(&bundle_bytes)
        .expect("encrypt bundle");
    send_envelope(&mut sender, &bundle_env).await;
    let bundle_wire = recv_envelope_recorded(&mut receiver, &mut observed_wire_frames).await;
    let mut bundle_plain = rx_channel
        .decrypt_frame(&bundle_wire)
        .expect("decrypt bundle");
    let bundle_entries = match decode_transfer_message(&mut bundle_plain).expect("decode bundle") {
        InnerTransferMessage::TransferBundle { entries } => entries,
        other => panic!("expected TransferBundle, got {other:?}"),
    };
    assert_eq!(bundle_entries.len(), 1);
    assert_eq!(bundle_entries[0].key, CANARY_KEY);
    assert_eq!(bundle_entries[0].value.expose_secret(), CANARY_VALUE);

    // Persist locally into the canary directory to confirm local paths never hit wire/room state.
    let serialized = SecretString::new(format!(
        "{}={}\n",
        bundle_entries[0].key,
        bundle_entries[0].value.expose_secret()
    ));
    write_env_atomic(&dest_auth, &serialized, false).expect("atomic write canary .env.local");

    // 4. TransferAck.
    let ack_bytes =
        encode_transfer_message(&InnerTransferMessage::TransferAck { applied_count: 1 })
            .expect("encode ack");
    let ack_env = rx_channel.encrypt_frame(&ack_bytes).expect("encrypt ack");
    send_envelope(&mut receiver, &ack_env).await;
    let ack_wire = recv_envelope_recorded(&mut sender, &mut observed_wire_frames).await;
    let mut ack_plain = tx_channel.decrypt_frame(&ack_wire).expect("decrypt ack");
    assert!(matches!(
        decode_transfer_message(&mut ack_plain).expect("decode ack"),
        InnerTransferMessage::TransferAck { applied_count: 1 }
    ));

    // Capture RoomManager Debug while the room is active and verify zero secret/session/path leaks.
    let rooms_debug = format!("{:?}", server.state.rooms);
    let local_dir_str = local_dir.to_string_lossy();
    let dest_path_str = dest_path.to_string_lossy();

    assert!(
        !rooms_debug.contains(&session_id),
        "rooms_debug leaked session_id: {rooms_debug}"
    );
    assert!(
        !rooms_debug.contains(CANARY_VALUE),
        "rooms_debug leaked canary value: {rooms_debug}"
    );
    assert!(
        !rooms_debug.contains(CANARY_KEY),
        "rooms_debug leaked canary key: {rooms_debug}"
    );
    assert!(
        !rooms_debug.contains(CANARY_PASSPHRASE),
        "rooms_debug leaked canary passphrase: {rooms_debug}"
    );
    assert!(
        !rooms_debug.contains(CANARY_LOCAL_DIR) && !rooms_debug.contains(local_dir_str.as_ref()),
        "rooms_debug leaked local path: {rooms_debug}"
    );

    assert!(
        !observed_wire_frames.is_empty(),
        "must have observed raw wire frames"
    );
    for raw_json in &observed_wire_frames {
        assert!(
            !raw_json.contains(CANARY_VALUE),
            "wire frame leaked CANARY_VALUE: {raw_json}"
        );
        assert!(
            !raw_json.contains(CANARY_KEY),
            "wire frame leaked CANARY_KEY: {raw_json}"
        );
        assert!(
            !raw_json.contains(CANARY_PASSPHRASE),
            "wire frame leaked CANARY_PASSPHRASE: {raw_json}"
        );
        assert!(
            !raw_json.contains(CANARY_LOCAL_DIR)
                && !raw_json.contains(local_dir_str.as_ref())
                && !raw_json.contains(dest_path_str.as_ref()),
            "wire frame leaked local path: {raw_json}"
        );
    }

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("audit_complete"),
            },
        },
    )
    .await;
    let closed = recv_envelope(&mut receiver).await;
    assert_eq!(
        closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("audit_complete"),
        }
    );
    wait_for_zero_rooms(&server.state).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}
