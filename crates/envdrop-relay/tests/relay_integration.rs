//! End-to-end integration tests for the `envdrop-relay` WebSocket and health endpoints.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use envdrop_core::limits::{MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
use envdrop_core::protocol::{WireEnvelope, WirePayload};
use envdrop_relay::config::RelayConfig;
use envdrop_relay::{RelayState, serve_on_listener};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

async fn recv_envelope(ws: &mut WsClient) -> WireEnvelope {
    let deadline = Duration::from_secs(3);
    loop {
        let next = tokio::time::timeout(deadline, ws.next())
            .await
            .expect("timed out waiting for ws frame")
            .expect("ws stream ended unexpectedly")
            .expect("ws frame error");

        match next {
            Message::Text(text) => {
                return serde_json::from_str(text.as_str()).expect("parse wire envelope json");
            }
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected non-text ws frame: {other:?}"),
        }
    }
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

#[tokio::test]
async fn two_clients_exchange_pake_and_encrypted_frames_and_close_destroys_room() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;
    assert_eq!(server.state.rooms.active_room_count(), 1);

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

    let sender_joined = recv_envelope(&mut sender).await;
    assert_eq!(sender_joined.payload, WirePayload::PeerJoined);
    let receiver_joined = recv_envelope(&mut receiver).await;
    assert_eq!(receiver_joined.payload, WirePayload::PeerJoined);

    // Exchange opaque PAKE messages in both directions.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: String::from("cGFrZS1tc2ctMQ=="),
            },
        },
    )
    .await;
    let rx_pake = recv_envelope(&mut receiver).await;
    assert_eq!(
        rx_pake.payload,
        WirePayload::PakeMessage {
            data_b64: String::from("cGFrZS1tc2ctMQ=="),
        }
    );

    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: String::from("cGFrZS1tc2ctMg=="),
            },
        },
    )
    .await;
    let tx_pake = recv_envelope(&mut sender).await;
    assert_eq!(
        tx_pake.payload,
        WirePayload::PakeMessage {
            data_b64: String::from("cGFrZS1tc2ctMg=="),
        }
    );

    // Forward an encrypted frame.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::EncryptedFrame {
                seq: 1,
                nonce_b64: String::from("bm9uY2UtMjQtYnl0ZXM="),
                ciphertext_b64: String::from("Y2lwaGVydGV4dC1kYXRh"),
            },
        },
    )
    .await;
    let rx_frame = recv_envelope(&mut receiver).await;
    assert_eq!(
        rx_frame.payload,
        WirePayload::EncryptedFrame {
            seq: 1,
            nonce_b64: String::from("bm9uY2UtMjQtYnl0ZXM="),
            ciphertext_b64: String::from("Y2lwaGVydGV4dC1kYXRh"),
        }
    );

    // Receiver sends SessionClosed; sender receives it and room is removed.
    send_envelope(
        &mut receiver,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::SessionClosed {
                reason: String::from("transfer_done"),
            },
        },
    )
    .await;

    let sender_closed = recv_envelope(&mut sender).await;
    assert_eq!(
        sender_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("transfer_done"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 0);

    server.stop().await;
}

#[tokio::test]
async fn third_participant_rejected_with_session_full() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;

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

    // Third participant attempts to join the full room.
    let (mut third, _) = connect_async(server.ws_url())
        .await
        .expect("connect third client");
    send_envelope(
        &mut third,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::JoinSession {
                session_id: session_id.clone(),
            },
        },
    )
    .await;
    let rejected = recv_envelope(&mut third).await;
    assert_eq!(
        rejected.payload,
        WirePayload::Error {
            code: String::from("session_full"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 1);

    // Original two peers remain connected and operational.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::EncryptedFrame {
                seq: 1,
                nonce_b64: String::from("AA=="),
                ciphertext_b64: String::from("AQ=="),
            },
        },
    )
    .await;
    let forwarded = recv_envelope(&mut receiver).await;
    assert!(matches!(
        forwarded.payload,
        WirePayload::EncryptedFrame { seq: 1, .. }
    ));

    server.stop().await;
}

#[tokio::test]
async fn room_expires_after_ttl_and_notifies_connected_peer() {
    let config = RelayConfig {
        session_ttl: Duration::from_millis(80),
        cleanup_interval: Duration::from_millis(20),
        ..RelayConfig::default()
    };
    let server = TestServer::start(config).await;

    let (mut sender, _) = connect_async(server.ws_url())
        .await
        .expect("connect sender");
    let _session_id = create_session(&mut sender).await;
    assert_eq!(server.state.rooms.active_room_count(), 1);

    let closed_env = recv_envelope(&mut sender).await;
    assert_eq!(
        closed_env.payload,
        WirePayload::SessionClosed {
            reason: String::from("session_expired"),
        }
    );
    assert_eq!(server.state.rooms.active_room_count(), 0);

    server.stop().await;
}

#[tokio::test]
async fn rejects_unsupported_version_zero_sequence_and_oversized_payload() {
    let server = TestServer::start(RelayConfig::default()).await;

    let (mut client, _) = connect_async(server.ws_url())
        .await
        .expect("connect client");

    // Unsupported version.
    send_envelope(
        &mut client,
        &WireEnvelope {
            version: PROTOCOL_VERSION + 1,
            session_id: None,
            payload: WirePayload::CreateSession,
        },
    )
    .await;
    let version_err = recv_envelope(&mut client).await;
    assert_eq!(
        version_err.payload,
        WirePayload::Error {
            code: String::from("unsupported_version"),
        }
    );

    // Zero sequence number.
    send_envelope(
        &mut client,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(String::from("0123456789abcdef0123456789abcdef")),
            payload: WirePayload::EncryptedFrame {
                seq: 0,
                nonce_b64: String::from("AA=="),
                ciphertext_b64: String::from("AA=="),
            },
        },
    )
    .await;
    let seq_err = recv_envelope(&mut client).await;
    assert_eq!(
        seq_err.payload,
        WirePayload::Error {
            code: String::from("invalid_sequence"),
        }
    );

    // Oversized payload (> MAX_PAYLOAD_BYTES) is rejected either by WS frame cap or envelope check.
    let oversized = format!(
        r#"{{"version":1,"session_id":"0123456789abcdef0123456789abcdef","payload":{{"type":"pake_message","data_b64":"{}"}}}}"#,
        "A".repeat(MAX_PAYLOAD_BYTES + 1024)
    );
    let _ = client.send(Message::Text(oversized.into())).await;
    let outcome = tokio::time::timeout(Duration::from_secs(2), client.next())
        .await
        .expect("timed out awaiting oversized rejection");
    match outcome {
        None | Some(Err(_)) | Some(Ok(Message::Close(_))) => {}
        Some(Ok(Message::Text(text))) => {
            let env: WireEnvelope = serde_json::from_str(text.as_str()).expect("valid error json");
            assert_eq!(
                env.payload,
                WirePayload::Error {
                    code: String::from("payload_too_large"),
                }
            );
        }
        Some(Ok(other)) => panic!("unexpected response to oversized frame: {other:?}"),
    }

    server.stop().await;
}

#[tokio::test]
async fn enforces_pake_limit_and_ip_rate_limit() {
    let pake_config = RelayConfig {
        max_pake_messages_per_session: 4,
        session_msg_rate_limit_per_sec: 100,
        ..RelayConfig::default()
    };
    let pake_server = TestServer::start(pake_config).await;

    let (mut sender, _) = connect_async(pake_server.ws_url())
        .await
        .expect("connect sender");
    let session_id = create_session(&mut sender).await;

    let (mut receiver, _) = connect_async(pake_server.ws_url())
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

    // 4 PAKE messages are allowed.
    for idx in 0..4 {
        let pake = WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id.clone()),
            payload: WirePayload::PakeMessage {
                data_b64: format!("msg-{idx}"),
            },
        };
        if idx % 2 == 0 {
            send_envelope(&mut sender, &pake).await;
            let forwarded = recv_envelope(&mut receiver).await;
            assert_eq!(forwarded.payload, pake.payload);
        } else {
            send_envelope(&mut receiver, &pake).await;
            let forwarded = recv_envelope(&mut sender).await;
            assert_eq!(forwarded.payload, pake.payload);
        }
    }

    // 5th PAKE message exceeds limit and tears down the room for both peers.
    send_envelope(
        &mut sender,
        &WireEnvelope {
            version: PROTOCOL_VERSION,
            session_id: Some(session_id),
            payload: WirePayload::PakeMessage {
                data_b64: String::from("overflow"),
            },
        },
    )
    .await;

    let sender_closed = recv_envelope(&mut sender).await;
    let receiver_closed = recv_envelope(&mut receiver).await;
    assert_eq!(
        sender_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("pake_limit_exceeded"),
        }
    );
    assert_eq!(
        receiver_closed.payload,
        WirePayload::SessionClosed {
            reason: String::from("pake_limit_exceeded"),
        }
    );
    assert_eq!(pake_server.state.rooms.active_room_count(), 0);
    pake_server.stop().await;

    // Verify per-IP upgrade rate limit returns HTTP 429 on 3rd attempt.
    let rate_config = RelayConfig {
        ip_rate_limit_per_min: 2,
        ..RelayConfig::default()
    };
    let rate_server = TestServer::start(rate_config).await;

    let (_ws1, _) = connect_async(rate_server.ws_url())
        .await
        .expect("1st upgrade allowed");
    let (_ws2, _) = connect_async(rate_server.ws_url())
        .await
        .expect("2nd upgrade allowed");
    let err = connect_async(rate_server.ws_url())
        .await
        .expect_err("3rd upgrade must be rate limited");

    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), 429);
        }
        other => panic!("expected HTTP 429 response, got {other:?}"),
    }

    rate_server.stop().await;
}

#[tokio::test]
async fn health_endpoint_returns_ok_and_protocol_version() {
    let server = TestServer::start(RelayConfig::default()).await;

    let mut stream = TcpStream::connect(server.addr)
        .await
        .expect("connect tcp stream");
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write health request");

    let mut raw_response = String::new();
    stream
        .read_to_string(&mut raw_response)
        .await
        .expect("read health response");

    let (head, body) = raw_response
        .split_once("\r\n\r\n")
        .expect("valid http response split");
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK header, got: {head}"
    );

    let parsed: serde_json::Value = serde_json::from_str(body).expect("parse health json");
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["protocol_version"], PROTOCOL_VERSION);

    server.stop().await;
}
