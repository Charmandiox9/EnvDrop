//! Axum HTTP health check and WebSocket blind-relay handlers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use envdrop_core::error::CoreError;
use envdrop_core::limits::PROTOCOL_VERSION;
use envdrop_core::protocol::{SessionRole, WireEnvelope, WirePayload, validate_envelope};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::RelayState;
use crate::rate_limit::SessionRateLimiter;
use crate::room::{OutboundEvent, RelayErrorCode};

const MAX_CLOSE_REASON_LEN: usize = 64;

/// Health check endpoint reporting relay status and supported protocol version.
pub async fn health_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::json!({
            "status": "ok",
            "protocol_version": PROTOCOL_VERSION,
        })
        .to_string(),
    )
}

/// WebSocket upgrade endpoint enforcing per-IP rate limits and payload bounds.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = resolve_client_ip(addr.ip(), &headers, state.config.trust_proxy_headers);
    if !state.ip_limiter.allow(client_ip) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }

    ws.max_message_size(state.config.max_payload_bytes)
        .max_frame_size(state.config.max_payload_bytes)
        .on_upgrade(move |socket| handle_socket(socket, state))
        .into_response()
}

fn resolve_client_ip(peer_ip: IpAddr, headers: &HeaderMap, trust_proxy_headers: bool) -> IpAddr {
    if !trust_proxy_headers {
        return peer_ip;
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return real_ip;
    }

    if let Some(forwarded_ip) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|first| first.trim().parse::<IpAddr>().ok())
    {
        return forwarded_ip;
    }

    peer_ip
}

async fn handle_socket(socket: WebSocket, state: Arc<RelayState>) {
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (client_tx, mut outbound_rx) =
        mpsc::channel::<OutboundEvent>(state.config.channel_capacity);

    let mut writer_handle = tokio::spawn(async move {
        let mut closed_explicitly = false;
        while let Some(event) = outbound_rx.recv().await {
            match event {
                OutboundEvent::SendText(json) => {
                    if ws_sink.send(Message::Text(json.into())).await.is_err() {
                        closed_explicitly = true;
                        break;
                    }
                }
                OutboundEvent::CloseWithReason { session_id, reason } => {
                    let env = WireEnvelope {
                        version: PROTOCOL_VERSION,
                        session_id: Some(session_id),
                        payload: WirePayload::SessionClosed { reason },
                    };
                    if let Ok(json) = serde_json::to_string(&env) {
                        let _ = ws_sink.send(Message::Text(json.into())).await;
                    }
                    let _ = ws_sink.send(Message::Close(None)).await;
                    closed_explicitly = true;
                    break;
                }
            }
        }
        if !closed_explicitly {
            let _ = ws_sink.send(Message::Close(None)).await;
        }
    });

    let mut active_session: Option<(String, SessionRole)> = None;
    let mut msg_limiter = SessionRateLimiter::new(state.config.session_msg_rate_limit_per_sec);
    let mut writer_finished = false;

    let read_result = tokio::time::timeout(state.config.max_connection_duration, async {
        loop {
            let next_msg = tokio::select! {
                _ = &mut writer_handle => {
                    writer_finished = true;
                    break;
                }
                incoming = ws_stream.next() => incoming,
            };

            let Some(msg_result) = next_msg else {
                break;
            };

            let msg = match msg_result {
                Ok(m) => m,
                Err(_) => break,
            };

            match msg {
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => break,
                Message::Binary(_) => {
                    if !msg_limiter.allow() {
                        send_error(
                            &client_tx,
                            active_session.as_ref().map(|(id, _)| id.clone()),
                            "rate_limited",
                        );
                        break;
                    }
                    send_error(
                        &client_tx,
                        active_session.as_ref().map(|(id, _)| id.clone()),
                        "unsupported_frame",
                    );
                }
                Message::Text(text) => {
                    if !msg_limiter.allow() {
                        send_error(
                            &client_tx,
                            active_session.as_ref().map(|(id, _)| id.clone()),
                            "rate_limited",
                        );
                        break;
                    }

                    let raw = text.as_str();
                    if !process_text_message(raw, &state, &client_tx, &mut active_session) {
                        break;
                    }
                }
            }
        }
    })
    .await;

    if read_result.is_err()
        && let Some((sid, _role)) = active_session.take()
    {
        state.rooms.close_room(&sid, None, "connection_timeout");
    }

    if let Some((sid, role)) = active_session.take() {
        state
            .rooms
            .close_room(&sid, Some(role), "peer_disconnected");
    }

    drop(client_tx);
    if !writer_finished {
        let _ = writer_handle.await;
    }
}

/// Processes a single inbound JSON text frame; returns `false` when the connection should close.
fn process_text_message(
    raw: &str,
    state: &RelayState,
    client_tx: &mpsc::Sender<OutboundEvent>,
    active_session: &mut Option<(String, SessionRole)>,
) -> bool {
    let active_sid_opt = active_session.as_ref().map(|(id, _)| id.clone());

    if raw.len() > state.config.max_payload_bytes {
        send_error(client_tx, active_sid_opt, "payload_too_large");
        return true;
    }

    let envelope: WireEnvelope = match serde_json::from_str(raw) {
        Ok(env) => env,
        Err(_) => {
            send_error(client_tx, active_sid_opt, "invalid_json");
            return true;
        }
    };

    if let Err(err) = validate_envelope(&envelope, raw.len()) {
        let code = map_core_error(&err);
        send_error(client_tx, active_sid_opt, code);
        return true;
    }

    match envelope.payload {
        WirePayload::CreateSession => {
            if active_session.is_some() {
                send_error(client_tx, active_sid_opt, "already_in_session");
                return true;
            }

            match state.rooms.create_room(
                client_tx.clone(),
                state.config.session_ttl,
                state.config.max_rooms,
            ) {
                Ok(session_id) => {
                    *active_session = Some((session_id.clone(), SessionRole::Sender));
                    let reply = WireEnvelope {
                        version: PROTOCOL_VERSION,
                        session_id: Some(session_id.clone()),
                        payload: WirePayload::SessionCreated {
                            session_id,
                            ttl_secs: state.config.session_ttl.as_secs(),
                        },
                    };
                    if !send_envelope(client_tx, &reply) {
                        if let Some((sid, role)) = active_session.take() {
                            state.rooms.close_room(&sid, Some(role), "slow_consumer");
                        }
                        return false;
                    }
                    true
                }
                Err(code) => {
                    send_error(client_tx, None, code.as_str());
                    true
                }
            }
        }
        WirePayload::JoinSession { session_id } => {
            if active_session.is_some() {
                send_error(client_tx, active_sid_opt, "already_in_session");
                return true;
            }

            if let Some(ref env_sid) = envelope.session_id
                && env_sid != &session_id
            {
                send_error(client_tx, Some(session_id), "session_mismatch");
                return true;
            }

            match state.rooms.join_room(&session_id, client_tx.clone()) {
                Ok(sender_tx) => {
                    *active_session = Some((session_id.clone(), SessionRole::Receiver));
                    let peer_joined = WireEnvelope {
                        version: PROTOCOL_VERSION,
                        session_id: Some(session_id.clone()),
                        payload: WirePayload::PeerJoined,
                    };
                    let Ok(json) = serde_json::to_string(&peer_joined) else {
                        if let Some((sid, role)) = active_session.take() {
                            state.rooms.close_room(&sid, Some(role), "internal_error");
                        }
                        return false;
                    };

                    match sender_tx.try_send(OutboundEvent::SendText(json.clone())) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            *active_session = None;
                            state.rooms.close_room(&session_id, None, "slow_consumer");
                            return false;
                        }
                        Err(TrySendError::Closed(_)) => {
                            *active_session = None;
                            state.rooms.close_room(
                                &session_id,
                                Some(SessionRole::Sender),
                                "peer_disconnected",
                            );
                            return false;
                        }
                    }

                    if client_tx.try_send(OutboundEvent::SendText(json)).is_err() {
                        *active_session = None;
                        state.rooms.close_room(&session_id, None, "slow_consumer");
                        return false;
                    }
                    true
                }
                Err(code) => {
                    send_error(client_tx, Some(session_id), code.as_str());
                    true
                }
            }
        }
        payload @ (WirePayload::PakeMessage { .. } | WirePayload::EncryptedFrame { .. }) => {
            let Some((active_sid, role)) = active_session.as_ref().cloned() else {
                send_error(client_tx, envelope.session_id, "session_required");
                return true;
            };

            if envelope.session_id.as_deref() != Some(active_sid.as_str()) {
                send_error(client_tx, Some(active_sid), "session_mismatch");
                return true;
            }

            let is_pake = matches!(payload, WirePayload::PakeMessage { .. });
            match state.rooms.forward_opaque(
                &active_sid,
                role,
                is_pake,
                state.config.max_pake_messages_per_session,
            ) {
                Ok(peer_tx) => {
                    let forwarded = WireEnvelope {
                        version: PROTOCOL_VERSION,
                        session_id: Some(active_sid.clone()),
                        payload,
                    };
                    let Ok(serialized) = serde_json::to_string(&forwarded) else {
                        send_error(client_tx, Some(active_sid), "internal_error");
                        return true;
                    };

                    match peer_tx.try_send(OutboundEvent::SendText(serialized)) {
                        Ok(()) => true,
                        Err(TrySendError::Full(_)) => {
                            *active_session = None;
                            state.rooms.close_room(&active_sid, None, "slow_consumer");
                            false
                        }
                        Err(TrySendError::Closed(_)) => {
                            *active_session = None;
                            state
                                .rooms
                                .close_room(&active_sid, Some(role), "peer_disconnected");
                            false
                        }
                    }
                }
                Err(RelayErrorCode::PakeLimitExceeded | RelayErrorCode::SessionExpired) => {
                    *active_session = None;
                    false
                }
                Err(code) => {
                    send_error(client_tx, Some(active_sid), code.as_str());
                    true
                }
            }
        }
        WirePayload::SessionClosed { reason } => {
            let Some((active_sid, role)) = active_session.take() else {
                send_error(client_tx, envelope.session_id, "session_required");
                return true;
            };

            if let Some(ref env_sid) = envelope.session_id
                && env_sid != &active_sid
            {
                *active_session = Some((active_sid.clone(), role));
                send_error(client_tx, Some(active_sid), "session_mismatch");
                return true;
            }

            let clean_reason = sanitize_reason(&reason);
            state
                .rooms
                .close_room(&active_sid, Some(role), &clean_reason);
            false
        }
        WirePayload::SessionCreated { .. }
        | WirePayload::PeerJoined
        | WirePayload::Error { .. } => {
            send_error(client_tx, active_sid_opt, "unsupported_payload");
            true
        }
    }
}

fn send_envelope(tx: &mpsc::Sender<OutboundEvent>, envelope: &WireEnvelope) -> bool {
    let Ok(json) = serde_json::to_string(envelope) else {
        return false;
    };
    tx.try_send(OutboundEvent::SendText(json)).is_ok()
}

fn send_error(tx: &mpsc::Sender<OutboundEvent>, session_id: Option<String>, code: &str) {
    let envelope = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id,
        payload: WirePayload::Error {
            code: code.to_owned(),
        },
    };
    let _ = send_envelope(tx, &envelope);
}

fn map_core_error(err: &CoreError) -> &'static str {
    match err {
        CoreError::UnsupportedProtocolVersion { .. } => "unsupported_version",
        CoreError::PayloadTooLarge { .. } => "payload_too_large",
        CoreError::InvalidSequenceNumber { .. } => "invalid_sequence",
        CoreError::InvalidSessionId => "invalid_session_id",
        _ => "invalid_envelope",
    }
}

fn sanitize_reason(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        raw.chars().take(MAX_CLOSE_REASON_LEN).collect()
    } else {
        String::from("peer_closed")
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use axum::http::{HeaderMap, HeaderValue};

    use super::{resolve_client_ip, sanitize_reason};

    #[test]
    fn sanitize_reason_accepts_safe_tokens_and_rejects_unsafe() {
        assert_eq!(sanitize_reason("user_cancelled"), "user_cancelled");
        assert_eq!(sanitize_reason("completed-ok"), "completed-ok");
        assert_eq!(sanitize_reason(""), "peer_closed");
        assert_eq!(sanitize_reason("bad reason!"), "peer_closed");
        assert_eq!(sanitize_reason("<script>"), "peer_closed");

        let long_valid = "a".repeat(80);
        assert_eq!(sanitize_reason(&long_valid).len(), 64);
    }

    #[test]
    fn resolve_client_ip_ignores_proxy_headers_unless_trusted() {
        let peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.10, 10.0.0.1"),
        );

        assert_eq!(resolve_client_ip(peer, &headers, false), peer);
        assert_eq!(
            resolve_client_ip(peer, &headers, true),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(
            resolve_client_ip(peer, &headers, true),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
    }
}
