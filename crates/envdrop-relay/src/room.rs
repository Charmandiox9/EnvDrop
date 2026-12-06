//! In-memory ephemeral room registry enforcing 2-peer capacity, TTLs, and PAKE limits.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use envdrop_core::limits::SESSION_ID_BYTES;
use envdrop_core::protocol::{SessionRole, validate_session_id};
use tokio::sync::mpsc;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Generates a cryptographically random 32-character lowercase hex session identifier.
pub fn generate_session_id() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; SESSION_ID_BYTES];
    getrandom::fill(&mut bytes)?;

    let mut hex = String::with_capacity(SESSION_ID_BYTES * 2);
    for byte in bytes {
        hex.push(HEX_LOWER[(byte >> 4) as usize] as char);
        hex.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    Ok(hex)
}

/// Outbound command queued onto an individual client's WebSocket writer task.
#[derive(Debug, Clone)]
pub enum OutboundEvent {
    /// Pre-serialized JSON wire envelope to forward verbatim as a text frame.
    SendText(String),
    /// Emits `session_closed` with `reason` and closes the WebSocket connection.
    CloseWithReason { session_id: String, reason: String },
}

/// Structured relay error codes mapped to wire `Error` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayErrorCode {
    /// Session ID failed 32-hex-digit format validation.
    InvalidSessionId,
    /// Room does not exist or was already closed.
    SessionNotFound,
    /// Room already has both sender and receiver connected.
    SessionFull,
    /// Room exceeded its configured TTL.
    SessionExpired,
    /// Attempted to forward before the receiver joined the room.
    PeerNotConnected,
    /// Session exceeded the maximum allowed PAKE messages.
    PakeLimitExceeded,
    /// Relay reached its maximum concurrent room limit.
    ServerBusy,
    /// OS CSPRNG failed while generating a session identifier.
    RandomnessUnavailable,
}

impl RelayErrorCode {
    /// Returns the stable wire error code string for this variant.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidSessionId => "invalid_session_id",
            Self::SessionNotFound => "session_not_found",
            Self::SessionFull => "session_full",
            Self::SessionExpired => "session_expired",
            Self::PeerNotConnected => "peer_not_connected",
            Self::PakeLimitExceeded => "pake_limit_exceeded",
            Self::ServerBusy => "server_busy",
            Self::RandomnessUnavailable => "internal_error",
        }
    }
}

struct Room {
    sender_tx: mpsc::Sender<OutboundEvent>,
    receiver_tx: Option<mpsc::Sender<OutboundEvent>>,
    expires_at: Instant,
    pake_messages_seen: u32,
}

/// Thread-safe, strictly in-memory registry of active two-party relay rooms.
#[derive(Default)]
pub struct RoomManager {
    rooms: Mutex<HashMap<String, Room>>,
}

impl std::fmt::Debug for RoomManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomManager")
            .field("active_rooms", &self.active_room_count())
            .finish()
    }
}

impl RoomManager {
    /// Creates an empty in-memory room manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates a new ephemeral room for `sender_tx` and returns its 32-hex `session_id`.
    pub fn create_room(
        &self,
        sender_tx: mpsc::Sender<OutboundEvent>,
        ttl: Duration,
        max_rooms: usize,
    ) -> Result<String, RelayErrorCode> {
        let now = Instant::now();
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());
        let _ = reap_expired_locked(&mut rooms, now);

        if rooms.len() >= max_rooms {
            return Err(RelayErrorCode::ServerBusy);
        }

        let mut session_id =
            generate_session_id().map_err(|_| RelayErrorCode::RandomnessUnavailable)?;
        while rooms.contains_key(&session_id) {
            session_id =
                generate_session_id().map_err(|_| RelayErrorCode::RandomnessUnavailable)?;
        }

        rooms.insert(
            session_id.clone(),
            Room {
                sender_tx,
                receiver_tx: None,
                expires_at: now + ttl,
                pake_messages_seen: 0,
            },
        );
        Ok(session_id)
    }

    /// Joins an existing room as the receiver, returning the sender's outbound channel.
    pub fn join_room(
        &self,
        session_id: &str,
        receiver_tx: mpsc::Sender<OutboundEvent>,
    ) -> Result<mpsc::Sender<OutboundEvent>, RelayErrorCode> {
        validate_session_id(session_id).map_err(|_| RelayErrorCode::InvalidSessionId)?;

        let now = Instant::now();
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());

        let Some(room) = rooms.get(session_id) else {
            return Err(RelayErrorCode::SessionNotFound);
        };

        if now >= room.expires_at {
            if let Some(expired) = rooms.remove(session_id) {
                notify_room_closed(session_id, &expired, None, "session_expired");
            }
            return Err(RelayErrorCode::SessionExpired);
        }

        if room.receiver_tx.is_some() {
            return Err(RelayErrorCode::SessionFull);
        }

        let room = rooms
            .get_mut(session_id)
            .ok_or(RelayErrorCode::SessionNotFound)?;
        room.receiver_tx = Some(receiver_tx);
        Ok(room.sender_tx.clone())
    }

    /// Validates room state, enforces PAKE limits, and returns the peer's outbound channel.
    pub fn forward_opaque(
        &self,
        session_id: &str,
        from: SessionRole,
        is_pake: bool,
        max_pake_msgs: u32,
    ) -> Result<mpsc::Sender<OutboundEvent>, RelayErrorCode> {
        let now = Instant::now();
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());

        let Some(room) = rooms.get(session_id) else {
            return Err(RelayErrorCode::SessionNotFound);
        };

        if now >= room.expires_at {
            if let Some(expired) = rooms.remove(session_id) {
                notify_room_closed(session_id, &expired, None, "session_expired");
            }
            return Err(RelayErrorCode::SessionExpired);
        }

        if is_pake {
            let next_count = room.pake_messages_seen.saturating_add(1);
            if next_count > max_pake_msgs {
                if let Some(removed) = rooms.remove(session_id) {
                    notify_room_closed(session_id, &removed, None, "pake_limit_exceeded");
                }
                return Err(RelayErrorCode::PakeLimitExceeded);
            }

            if let Some(mut_room) = rooms.get_mut(session_id) {
                mut_room.pake_messages_seen = next_count;
            }
        }

        let room = rooms
            .get(session_id)
            .ok_or(RelayErrorCode::SessionNotFound)?;
        match from {
            SessionRole::Sender => room
                .receiver_tx
                .clone()
                .ok_or(RelayErrorCode::PeerNotConnected),
            SessionRole::Receiver => Ok(room.sender_tx.clone()),
        }
    }

    /// Atomically removes a room and notifies remaining peer(s) with `CloseWithReason`.
    pub fn close_room(&self, session_id: &str, initiator: Option<SessionRole>, reason: &str) {
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(room) = rooms.remove(session_id) {
            notify_room_closed(session_id, &room, initiator, reason);
        }
    }

    /// Removes all expired rooms and notifies any connected peers with `session_expired`.
    pub fn reap_expired_rooms(&self) -> usize {
        let now = Instant::now();
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());
        reap_expired_locked(&mut rooms, now)
    }

    /// Closes and removes all active rooms, notifying connected peers with `reason`.
    pub fn close_all_rooms(&self, reason: &str) {
        let mut rooms = self.rooms.lock().unwrap_or_else(|e| e.into_inner());
        for (session_id, room) in rooms.drain() {
            notify_room_closed(&session_id, &room, None, reason);
        }
    }

    /// Returns the current number of active rooms stored in memory.
    pub fn active_room_count(&self) -> usize {
        self.rooms.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

fn reap_expired_locked(rooms: &mut HashMap<String, Room>, now: Instant) -> usize {
    let expired_ids: Vec<String> = rooms
        .iter()
        .filter(|&(_, room)| now >= room.expires_at)
        .map(|(id, _)| id.clone())
        .collect();

    let count = expired_ids.len();
    for id in expired_ids {
        if let Some(room) = rooms.remove(&id) {
            notify_room_closed(&id, &room, None, "session_expired");
        }
    }
    count
}

fn notify_room_closed(session_id: &str, room: &Room, initiator: Option<SessionRole>, reason: &str) {
    let event = OutboundEvent::CloseWithReason {
        session_id: session_id.to_owned(),
        reason: reason.to_owned(),
    };

    if initiator != Some(SessionRole::Sender) {
        let _ = room.sender_tx.try_send(event.clone());
    }
    if initiator != Some(SessionRole::Receiver)
        && let Some(receiver_tx) = &room.receiver_tx
    {
        let _ = receiver_tx.try_send(event);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use envdrop_core::limits::SESSION_ID_BYTES;
    use envdrop_core::protocol::{SessionRole, validate_session_id};
    use tokio::sync::mpsc;

    use super::{OutboundEvent, RelayErrorCode, RoomManager, generate_session_id};

    #[test]
    fn generate_session_id_produces_valid_32_hex() {
        let sid = generate_session_id().expect("getrandom should succeed");
        assert_eq!(sid.len(), SESSION_ID_BYTES * 2);
        assert!(validate_session_id(&sid).is_ok());
        assert!(
            sid.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
    }

    #[test]
    fn room_lifecycle_enforces_two_peer_cap_and_disconnect_cleanup() {
        let manager = RoomManager::new();
        let (sender_tx, _sender_rx) = mpsc::channel(8);
        let (receiver_tx, mut receiver_rx) = mpsc::channel(8);
        let (third_tx, _third_rx) = mpsc::channel(8);

        let sid = manager
            .create_room(sender_tx, Duration::from_secs(60), 16)
            .expect("create room");
        assert_eq!(manager.active_room_count(), 1);

        // Forwarding before receiver joins fails with PeerNotConnected.
        let err = manager
            .forward_opaque(&sid, SessionRole::Sender, false, 10)
            .expect_err("peer not yet joined");
        assert_eq!(err, RelayErrorCode::PeerNotConnected);

        // Receiver joins successfully.
        assert!(manager.join_room(&sid, receiver_tx).is_ok());

        // Third participant is rejected with SessionFull.
        let err = manager
            .join_room(&sid, third_tx)
            .expect_err("third peer must be rejected");
        assert_eq!(err, RelayErrorCode::SessionFull);

        // Sender closes room; receiver receives CloseWithReason and room is removed.
        manager.close_room(&sid, Some(SessionRole::Sender), "peer_disconnected");
        assert_eq!(manager.active_room_count(), 0);
        let event = receiver_rx.try_recv().expect("receiver notified");
        assert!(matches!(
            event,
            OutboundEvent::CloseWithReason { reason, .. } if reason == "peer_disconnected"
        ));
    }

    #[test]
    fn pake_limit_tears_down_room_and_notifies_both_peers() {
        let manager = RoomManager::new();
        let (sender_tx, mut sender_rx) = mpsc::channel(8);
        let (receiver_tx, mut receiver_rx) = mpsc::channel(8);

        let sid = manager
            .create_room(sender_tx, Duration::from_secs(60), 16)
            .expect("create room");
        manager.join_room(&sid, receiver_tx).expect("join room");

        assert!(
            manager
                .forward_opaque(&sid, SessionRole::Sender, true, 2)
                .is_ok()
        );
        assert!(
            manager
                .forward_opaque(&sid, SessionRole::Receiver, true, 2)
                .is_ok()
        );

        let err = manager
            .forward_opaque(&sid, SessionRole::Sender, true, 2)
            .expect_err("3rd PAKE message exceeds max 2");
        assert_eq!(err, RelayErrorCode::PakeLimitExceeded);
        assert_eq!(manager.active_room_count(), 0);

        assert!(matches!(
            sender_rx.try_recv().expect("sender notified"),
            OutboundEvent::CloseWithReason { reason, .. } if reason == "pake_limit_exceeded"
        ));
        assert!(matches!(
            receiver_rx.try_recv().expect("receiver notified"),
            OutboundEvent::CloseWithReason { reason, .. } if reason == "pake_limit_exceeded"
        ));
    }

    #[test]
    fn reap_expired_rooms_notifies_peers_and_clears_rooms() {
        let manager = RoomManager::new();
        let (sender_tx, mut sender_rx) = mpsc::channel(8);
        let sid = manager
            .create_room(sender_tx, Duration::from_nanos(1), 16)
            .expect("create room");

        std::thread::sleep(Duration::from_millis(5));
        let reaped = manager.reap_expired_rooms();
        assert_eq!(reaped, 1);
        assert_eq!(manager.active_room_count(), 0);

        let event = sender_rx.try_recv().expect("sender notified of expiry");
        assert!(matches!(
            event,
            OutboundEvent::CloseWithReason { session_id, reason }
                if session_id == sid && reason == "session_expired"
        ));
    }
}
