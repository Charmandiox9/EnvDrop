//! End-to-end cryptographic WebSocket integration tests through `envdrop-relay`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use envdrop_core::crypto::{PakeHandshake, SecureChannel};
use envdrop_core::error::CoreError;
use envdrop_core::invite::InviteCode;
use envdrop_core::limits::PROTOCOL_VERSION;
use envdrop_core::protocol::{SessionRole, WireEnvelope, WirePayload};
use envdrop_relay::config::RelayConfig;
use envdrop_relay::{RelayState, serve_on_listener};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type WsClient = WebSocketStream<MaybeTlsStream<TcpStream>>;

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

async fn recv_envelope(ws: &mut WsClient) -> WireEnvelope {
    let text = recv_raw_text(ws).await;
    serde_json::from_str(&text).expect("parse wire envelope json")
}

async fn create_session(ws: &mut WsClient) -> String {
    send_envelope(
        ws,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: None,
            payload: WirePayload::CreateSession,
        },
    )
    .await;

    let reply = recv_envelope(ws).await;
    assert_eq!(reply.version, PROTOCOL_VERSION);
    match reply.payload {
        WirePayload::SessionCreated { session_id, .. } => {
            assert_eq!(reply.session_id.as_deref(), Some(session_id.as_str()));
            session_id
        }
        other => panic!("expected SessionCreated, got {other:?}"),
    }
}

async fn join_and_handshake(
    sender: &mut WsClient,
    receiver: &mut WsClient,
    session_id: &str,
    tx_passphrase: &str,
    rx_passphrase: &str,
) -> (SecureChannel, SecureChannel) {
    send_envelope(
        receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.to_owned()),
            payload: WirePayload::JoinSession {
                session_id: session_id.to_owned(),
            },
        },
    )
    .await;

    assert_eq!(recv_envelope(sender).await.payload, WirePayload::PeerJoined);
    assert_eq!(
        recv_envelope(receiver).await.payload,
        WirePayload::PeerJoined
    );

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
    let rx_in_env = recv_envelope(receiver).await;
    let rx_in_bytes = match rx_in_env.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode sender pake msg"),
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
    let tx_in_env = recv_envelope(sender).await;
    let tx_in_bytes = match tx_in_env.payload {
        WirePayload::PakeMessage { data_b64 } => BASE64_STANDARD
            .decode(data_b64)
            .expect("decode receiver pake msg"),
        other => panic!("expected PakeMessage, got {other:?}"),
    };

    let tx_channel = tx_pake.finish(&tx_in_bytes).expect("finish sender pake");
    let rx_channel = rx_pake.finish(&rx_in_bytes).expect("finish receiver pake");
    (tx_channel, rx_channel)
}

#[tokio::test]
async fn e2e_spake2_key_confirm_sas_and_encrypted_transfer_through_relay() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;
    assert_eq!(server.state.rooms.active_room_count(), 1);

    let tx_invite = InviteCode::generate(session_id.clone()).expect("generate invite");
    let shareable = tx_invite.to_shareable_string();
    let rx_invite = InviteCode::parse(shareable.expose_secret()).expect("parse invite");
    assert_eq!(rx_invite.session_id(), session_id);

    let (mut receiver, _) = connect_async(server.ws_url())
        .await
        .expect("connect receiver");

    let (mut tx_channel, mut rx_channel) = join_and_handshake(
        &mut sender,
        &mut receiver,
        &session_id,
        tx_invite.expose_passphrase(),
        rx_invite.expose_passphrase(),
    )
    .await;

    assert_eq!(tx_channel.sas(), rx_channel.sas());

    let tx_confirm = tx_channel
        .encrypt_key_confirm()
        .expect("encrypt tx key confirm");
    send_envelope(&mut sender, &tx_confirm).await;
    let rx_confirm_in = recv_envelope(&mut receiver).await;
    rx_channel
        .verify_key_confirm(&rx_confirm_in)
        .expect("verify tx key confirm");

    let rx_confirm = rx_channel
        .encrypt_key_confirm()
        .expect("encrypt rx key confirm");
    send_envelope(&mut receiver, &rx_confirm).await;
    let tx_confirm_in = recv_envelope(&mut sender).await;
    tx_channel
        .verify_key_confirm(&tx_confirm_in)
        .expect("verify rx key confirm");

    let secret_payload = b"DATABASE_URL=postgres://app:supersecret_token_99@db.internal/prod";
    let encrypted_env = tx_channel
        .encrypt_frame(secret_payload)
        .expect("encrypt secret payload");
    send_envelope(&mut sender, &encrypted_env).await;

    let raw_wire_json = recv_raw_text(&mut receiver).await;
    assert!(!raw_wire_json.contains("DATABASE_URL"));
    assert!(!raw_wire_json.contains("supersecret_token_99"));

    let wire_env: WireEnvelope = serde_json::from_str(&raw_wire_json).expect("parse wire frame");
    let decrypted = rx_channel
        .decrypt_frame(&wire_env)
        .expect("decrypt secret payload");
    assert_eq!(decrypted, secret_payload);

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("transfer_done"),
            },
        },
    )
    .await;

    let closed = recv_envelope(&mut receiver).await;
    assert_eq!(
        closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("transfer_done"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}

#[tokio::test]
async fn e2e_wrong_invite_aborts_session_and_destroys_room() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;
    let tx_invite = InviteCode::generate(session_id.clone()).expect("generate invite");
    let rx_invite = InviteCode::from_parts(session_id.clone(), "WXYZ-2345-6789-ABCD")
        .expect("build wrong invite");

    let (mut receiver, _) = connect_async(server.ws_url())
        .await
        .expect("connect receiver");

    let (mut tx_channel, mut rx_channel) = join_and_handshake(
        &mut sender,
        &mut receiver,
        &session_id,
        tx_invite.expose_passphrase(),
        rx_invite.expose_passphrase(),
    )
    .await;

    assert_ne!(tx_channel.sas(), rx_channel.sas());

    let tx_confirm = tx_channel
        .encrypt_key_confirm()
        .expect("encrypt tx key confirm");
    send_envelope(&mut sender, &tx_confirm).await;
    let rx_confirm_in = recv_envelope(&mut receiver).await;

    assert!(matches!(
        rx_channel.verify_key_confirm(&rx_confirm_in),
        Err(CoreError::AuthenticationFailed)
    ));

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("auth_failed"),
            },
        },
    )
    .await;

    let sender_closed = recv_envelope(&mut sender).await;
    assert_eq!(
        sender_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("auth_failed"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}

#[tokio::test]
async fn e2e_tampered_and_replayed_frames_rejected_over_relay() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;
    let invite = InviteCode::generate(session_id.clone()).expect("generate invite");

    let (mut receiver, _) = connect_async(server.ws_url())
        .await
        .expect("connect receiver");

    let (mut tx_channel, mut rx_channel) = join_and_handshake(
        &mut sender,
        &mut receiver,
        &session_id,
        invite.expose_passphrase(),
        invite.expose_passphrase(),
    )
    .await;

    let tx_confirm = tx_channel.encrypt_key_confirm().expect("tx key confirm");
    send_envelope(&mut sender, &tx_confirm).await;
    let rx_confirm_in = recv_envelope(&mut receiver).await;
    rx_channel
        .verify_key_confirm(&rx_confirm_in)
        .expect("verify tx key confirm");

    let valid_frame = tx_channel
        .encrypt_frame(b"SECRET_KEY=alpha")
        .expect("encrypt valid frame");

    let mut tampered = valid_frame.clone();
    if let WirePayload::EncryptedFrame { ciphertext_b64, .. } = &mut tampered.payload {
        let mut raw = BASE64_STANDARD.decode(&*ciphertext_b64).expect("decode ct");
        raw[0] ^= 0x80;
        *ciphertext_b64 = BASE64_STANDARD.encode(raw);
    }

    send_envelope(&mut sender, &tampered).await;
    let tampered_in = recv_envelope(&mut receiver).await;
    assert!(matches!(
        rx_channel.decrypt_frame(&tampered_in),
        Err(CoreError::AuthenticationFailed)
    ));

    send_envelope(&mut sender, &valid_frame).await;
    let valid_in = recv_envelope(&mut receiver).await;
    assert_eq!(
        rx_channel
            .decrypt_frame(&valid_in)
            .expect("genuine frame succeeds after tampered rejection"),
        b"SECRET_KEY=alpha"
    );

    send_envelope(&mut sender, &valid_frame).await;
    let replayed_in = recv_envelope(&mut receiver).await;
    assert!(matches!(
        rx_channel.decrypt_frame(&replayed_in),
        Err(CoreError::ReplayDetected {
            received: 2,
            last_accepted: 2
        })
    ));

    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("test_done"),
            },
        },
    )
    .await;
    let _ = recv_envelope(&mut receiver).await;
    assert_eq!(server.state.rooms.active_room_count(), 0);

    tx_channel.close();
    rx_channel.close();
    server.stop().await;
}
