//! Trabajador WebSocket en segundo plano para emparejamiento PAKE y verificación SAS.

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use eframe::egui;
use envdrop_core::crypto::{PakeHandshake, SasCode, SecureChannel};
use envdrop_core::error::CoreError;
use envdrop_core::invite::InviteCode;
use envdrop_core::limits::{MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
use envdrop_core::package::TransferPackage;
use envdrop_core::protocol::{
    SessionRole, SessionState, WireEnvelope, WirePayload, validate_envelope,
};
use envdrop_core::secret::SecretEntry;
use envdrop_core::transfer::{
    InnerTransferMessage, TransferItem, bundle_from_package, decode_transfer_message,
    encode_transfer_message, manifest_from_package, validate_bundle_matches_manifest,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// URL predeterminada para desarrollo local con el relay en loopback.
pub const DEFAULT_LOCAL_RELAY_URL: &str = "ws://127.0.0.1:8080/ws";

const SAS_CONFIRM_PAYLOAD: &[u8] = b"envdrop-v1-sas-ok";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Valida que la URL del relay use `wss://` o `ws://` exclusivamente en loopback local.
pub fn validate_relay_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("La URL del relay no puede estar vacía");
    }

    if trimmed.chars().any(char::is_whitespace) {
        return Err("La URL del relay no debe contener espacios");
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("wss://") {
        let rest = &trimmed[6..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if extract_host_port(authority).is_none() {
            return Err("La URL wss:// debe incluir un host válido sin credenciales");
        }
        return Ok(format!("wss://{rest}"));
    }

    if lower.starts_with("ws://") {
        let rest = &trimmed[5..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let Some((host, _port)) = extract_host_port(authority) else {
            return Err("Usa wss:// para servidores remotos (ws:// solo permitido en localhost)");
        };

        if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" {
            return Ok(format!("ws://{rest}"));
        }

        return Err("Usa wss:// para servidores remotos (ws:// solo permitido en localhost)");
    }

    Err("La URL del relay debe iniciar con wss:// o ws://localhost")
}

fn extract_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        if host.len() <= 2 {
            return None;
        }
        let after = &authority[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?;
        validate_port(port)?;
        return Some((host, Some(port)));
    }

    if authority.contains('[') || authority.contains(']') {
        return None;
    }

    if let Some((host, port)) = authority.split_once(':') {
        if host.is_empty() {
            return None;
        }
        validate_port(port)?;
        return Some((host, Some(port)));
    }

    Some((authority, None))
}

fn validate_port(port: &str) -> Option<()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed = port.parse::<u16>().ok()?;
    if parsed == 0 {
        return None;
    }
    Some(())
}

/// Comandos enviados desde la interfaz hacia el trabajador de sesión E2EE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCommand {
    /// Confirma que el usuario verificó la coincidencia del código SAS.
    ConfirmSas,
    /// Rechaza el código SAS y aborta la sesión.
    RejectSas,
    /// Autoriza en el receptor el envío de `ReceiverApproved` tras revisar manifiesto y destino.
    ApproveReceiverTransfer,
    /// Autoriza en el emisor el cifrado y envío de los valores secretos (`TransferBundle`).
    ApproveSenderTransfer,
    /// Notifica al trabajador que la escritura atómica en el receptor concluyó con éxito.
    CompleteReceiverWrite { applied_count: usize },
    /// Notifica al trabajador que falló la escritura segura en el receptor.
    FailReceiverWrite,
    /// Cancela la sesión activa por decisión del usuario o cierre de la ventana.
    Cancel,
}

/// Eventos emitidos por el trabajador de sesión hacia el hilo de la interfaz.
pub enum SessionEvent {
    /// Transición del estado del protocolo de sesión.
    StateChanged(SessionState),
    /// El relay creó la sala y la invitación local está lista para mostrarse.
    InviteReady { invite: InviteCode, ttl_secs: u64 },
    /// El intercambio PAKE y la confirmación de clave finalizaron; SAS listo.
    SasReady { sas: SasCode },
    /// Ambos pares confirmaron el SAS y el canal autenticado quedó verificado.
    ChannelVerified,
    /// El receptor recibió el manifiesto de nombres de variables (sin valores).
    ManifestReceived { keys: Vec<String> },
    /// El receptor aprobó el destino y el merge; el emisor puede solicitar doble autorización.
    ReceiverReadyForTransfer,
    /// El receptor descifró y validó el paquete de variables recibido.
    BundleReceived { entries: Vec<SecretEntry> },
    /// La transferencia cifrada y escritura local finalizaron correctamente.
    TransferCompleted { applied_count: usize },
    /// Falló la verificación criptográfica (código incorrecto o manipulación).
    AuthFailed { message: String },
    /// La sesión fue cerrada por el par, el relay o el usuario.
    SessionClosed { reason: String },
    /// Error de red o protocolo durante el emparejamiento o la transferencia.
    Error { message: String },
}

impl fmt::Debug for SessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StateChanged(state) => f.debug_tuple("StateChanged").field(state).finish(),
            Self::InviteReady { invite, ttl_secs } => f
                .debug_struct("InviteReady")
                .field("session_id", &invite.session_id())
                .field("passphrase", &"[REDACTED]")
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::SasReady { sas } => f.debug_struct("SasReady").field("sas", sas).finish(),
            Self::ChannelVerified => f.write_str("ChannelVerified"),
            Self::ManifestReceived { keys } => f
                .debug_struct("ManifestReceived")
                .field("keys", keys)
                .finish(),
            Self::ReceiverReadyForTransfer => f.write_str("ReceiverReadyForTransfer"),
            Self::BundleReceived { entries } => f
                .debug_struct("BundleReceived")
                .field("entry_count", &entries.len())
                .finish(),
            Self::TransferCompleted { applied_count } => f
                .debug_struct("TransferCompleted")
                .field("applied_count", applied_count)
                .finish(),
            Self::AuthFailed { message } => f
                .debug_struct("AuthFailed")
                .field("message", message)
                .finish(),
            Self::SessionClosed { reason } => f
                .debug_struct("SessionClosed")
                .field("reason", reason)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// Controlador sin bloqueo para comunicarse con el hilo de red de una sesión E2EE.
pub struct SessionController {
    cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    event_rx: std::sync::mpsc::Receiver<SessionEvent>,
}

impl fmt::Debug for SessionController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionController").finish_non_exhaustive()
    }
}

impl Drop for SessionController {
    fn drop(&mut self) {
        self.cancel();
    }
}

enum WorkerRoleInit {
    Sender { package: TransferPackage },
    Receiver { invite: InviteCode },
}

impl SessionController {
    /// Inicia un trabajador de sesión en rol de emisor con el paquete validado en memoria.
    pub fn start_sender(
        relay_url: String,
        package: TransferPackage,
        repaint_ctx: Option<egui::Context>,
    ) -> Self {
        Self::spawn(WorkerRoleInit::Sender { package }, relay_url, repaint_ctx)
    }

    /// Inicia un trabajador de sesión en rol de receptor con la invitación analizada.
    pub fn start_receiver(
        relay_url: String,
        invite: InviteCode,
        repaint_ctx: Option<egui::Context>,
    ) -> Self {
        Self::spawn(WorkerRoleInit::Receiver { invite }, relay_url, repaint_ctx)
    }

    fn spawn(
        role_init: WorkerRoleInit,
        relay_url: String,
        repaint_ctx: Option<egui::Context>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                emit_event(
                    &event_tx,
                    repaint_ctx.as_ref(),
                    SessionEvent::Error {
                        message: String::from("No se pudo iniciar el runtime de red local."),
                    },
                );
                return;
            };

            rt.block_on(run_worker(
                role_init,
                relay_url,
                cmd_rx,
                event_tx,
                repaint_ctx,
            ));
        });

        Self { cmd_tx, event_rx }
    }

    /// Envía un comando al trabajador en segundo plano.
    pub fn send_command(&self, cmd: SessionCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Extrae el siguiente evento disponible sin bloquear el hilo de la UI.
    pub fn try_recv_event(&self) -> Option<SessionEvent> {
        self.event_rx.try_recv().ok()
    }

    /// Solicita la cancelación limpia de la sesión activa.
    pub fn cancel(&self) {
        self.send_command(SessionCommand::Cancel);
    }
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsSink = futures_util::stream::SplitSink<WsStream, Message>;
type WsRead = futures_util::stream::SplitStream<WsStream>;

fn emit_event(
    tx: &std::sync::mpsc::Sender<SessionEvent>,
    ctx: Option<&egui::Context>,
    event: SessionEvent,
) {
    let _ = tx.send(event);
    if let Some(ctx) = ctx {
        ctx.request_repaint();
    }
}

async fn run_worker(
    role_init: WorkerRoleInit,
    relay_url: String,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<egui::Context>,
) {
    let (mut initial_invite, sender_package) = match role_init {
        WorkerRoleInit::Sender { package } => (None, Some(package)),
        WorkerRoleInit::Receiver { invite } => (Some(invite), None),
    };
    let mut sender_package_guard = PackageClearGuard(sender_package);

    let connect_fut = tokio::time::timeout(CONNECT_TIMEOUT, connect_async(&relay_url));
    let ws_stream = tokio::select! {
        res = connect_fut => {
            match res {
                Ok(Ok((stream, _response))) => stream,
                Ok(Err(err)) => {
                    clear_invite(&mut initial_invite);
                    sender_package_guard.clear();
                    emit_event(
                        &event_tx,
                        repaint_ctx.as_ref(),
                        SessionEvent::Error {
                            message: format!("No se pudo conectar al relay: {err}"),
                        },
                    );
                    return;
                }
                Err(_) => {
                    clear_invite(&mut initial_invite);
                    sender_package_guard.clear();
                    emit_event(
                        &event_tx,
                        repaint_ctx.as_ref(),
                        SessionEvent::Error {
                            message: String::from("Tiempo de espera agotado al conectar con el relay."),
                        },
                    );
                    return;
                }
            }
        }
        cmd = cmd_rx.recv() => {
            clear_invite(&mut initial_invite);
            sender_package_guard.clear();
            if matches!(cmd, None | Some(SessionCommand::Cancel | SessionCommand::RejectSas)) {
                emit_event(
                    &event_tx,
                    repaint_ctx.as_ref(),
                    SessionEvent::SessionClosed {
                        reason: String::from("user_cancelled"),
                    },
                );
            }
            return;
        }
    };

    let (mut ws_sink, mut ws_read) = ws_stream.split();

    let channel_result = match initial_invite.take() {
        None => {
            run_sender_handshake(
                &mut ws_sink,
                &mut ws_read,
                &mut cmd_rx,
                &event_tx,
                repaint_ctx.as_ref(),
            )
            .await
        }
        Some(invite) => {
            run_receiver_handshake(
                invite,
                &mut ws_sink,
                &mut ws_read,
                &mut cmd_rx,
                &event_tx,
                repaint_ctx.as_ref(),
            )
            .await
        }
    };

    let mut channel = match channel_result {
        Some(channel) => channel,
        None => {
            sender_package_guard.clear();
            let _ = ws_sink.close().await;
            return;
        }
    };

    let verified = run_sas_confirmation(
        &mut channel,
        &mut ws_sink,
        &mut ws_read,
        &mut cmd_rx,
        &event_tx,
        repaint_ctx.as_ref(),
    )
    .await;

    if !verified {
        sender_package_guard.clear();
        channel.close();
        let _ = ws_sink.close().await;
        return;
    }

    emit_event(
        &event_tx,
        repaint_ctx.as_ref(),
        SessionEvent::ChannelVerified,
    );
    emit_event(
        &event_tx,
        repaint_ctx.as_ref(),
        SessionEvent::StateChanged(SessionState::ManifestReview),
    );

    match sender_package_guard.take() {
        Some(package) => {
            run_sender_transfer(
                package,
                &mut channel,
                &mut ws_sink,
                &mut ws_read,
                &mut cmd_rx,
                &event_tx,
                repaint_ctx.as_ref(),
            )
            .await;
        }
        None => {
            run_receiver_transfer(
                &mut channel,
                &mut ws_sink,
                &mut ws_read,
                &mut cmd_rx,
                &event_tx,
                repaint_ctx.as_ref(),
            )
            .await;
        }
    }

    channel.close();
    let _ = ws_sink.close().await;
}

async fn run_sender_handshake(
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<SecureChannel> {
    let create_env = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id: None,
        payload: WirePayload::CreateSession,
    };
    if let Err(msg) = send_envelope(ws_sink, &create_env).await {
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return None;
    }

    let (session_id, ttl_secs) =
        match recv_envelope(ws_read, cmd_rx, ws_sink, None, event_tx, repaint_ctx).await? {
            WireEnvelope {
                payload:
                    WirePayload::SessionCreated {
                        session_id,
                        ttl_secs,
                    },
                ..
            } => (session_id, ttl_secs),
            WireEnvelope {
                payload: WirePayload::Error { code },
                ..
            } => {
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::Error {
                        message: format_relay_error(&code),
                    },
                );
                return None;
            }
            WireEnvelope {
                payload: WirePayload::SessionClosed { reason },
                ..
            } => {
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::SessionClosed { reason },
                );
                return None;
            }
            _ => {
                emit_protocol_error(ws_sink, None, event_tx, repaint_ctx).await;
                return None;
            }
        };

    let mut invite = match InviteCode::generate(session_id.clone()) {
        Ok(invite) => invite,
        Err(err) => {
            let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: err.to_string(),
                },
            );
            return None;
        }
    };

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::InviteReady {
            invite: invite.clone(),
            ttl_secs,
        },
    );
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::AwaitingPeer),
    );

    match recv_envelope(
        ws_read,
        cmd_rx,
        ws_sink,
        Some(&session_id),
        event_tx,
        repaint_ctx,
    )
    .await?
    {
        WireEnvelope {
            payload: WirePayload::PeerJoined,
            ..
        } => {}
        WireEnvelope {
            payload: WirePayload::Error { code },
            ..
        } => {
            invite.clear();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: format_relay_error(&code),
                },
            );
            return None;
        }
        WireEnvelope {
            payload: WirePayload::SessionClosed { reason },
            ..
        } => {
            invite.clear();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed { reason },
            );
            return None;
        }
        _ => {
            invite.clear();
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return None;
        }
    }

    let channel = perform_pake_and_confirm(
        SessionRole::Sender,
        &session_id,
        &mut invite,
        ws_sink,
        ws_read,
        cmd_rx,
        event_tx,
        repaint_ctx,
    )
    .await;
    invite.clear();
    channel
}

async fn run_receiver_handshake(
    mut invite: InviteCode,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<SecureChannel> {
    let session_id = invite.session_id().to_owned();
    let join_env = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id: Some(session_id.clone()),
        payload: WirePayload::JoinSession {
            session_id: session_id.clone(),
        },
    };
    if let Err(msg) = send_envelope(ws_sink, &join_env).await {
        invite.clear();
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return None;
    }

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::AwaitingPeer),
    );

    match recv_envelope(
        ws_read,
        cmd_rx,
        ws_sink,
        Some(&session_id),
        event_tx,
        repaint_ctx,
    )
    .await?
    {
        WireEnvelope {
            payload: WirePayload::PeerJoined,
            ..
        } => {}
        WireEnvelope {
            payload: WirePayload::Error { code },
            ..
        } => {
            invite.clear();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: format_relay_error(&code),
                },
            );
            return None;
        }
        WireEnvelope {
            payload: WirePayload::SessionClosed { reason },
            ..
        } => {
            invite.clear();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed { reason },
            );
            return None;
        }
        _ => {
            invite.clear();
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return None;
        }
    }

    let channel = perform_pake_and_confirm(
        SessionRole::Receiver,
        &session_id,
        &mut invite,
        ws_sink,
        ws_read,
        cmd_rx,
        event_tx,
        repaint_ctx,
    )
    .await;
    invite.clear();
    channel
}

#[allow(clippy::too_many_arguments)]
async fn perform_pake_and_confirm(
    role: SessionRole,
    session_id: &str,
    invite: &mut InviteCode,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<SecureChannel> {
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Handshaking),
    );

    let (handshake, pake_out) =
        match PakeHandshake::start(role, session_id.to_owned(), invite.expose_passphrase()) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = send_close(ws_sink, Some(session_id.to_owned()), "pake_error").await;
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::Error {
                        message: err.to_string(),
                    },
                );
                return None;
            }
        };

    let pake_env = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id: Some(session_id.to_owned()),
        payload: WirePayload::PakeMessage {
            data_b64: BASE64_STANDARD.encode(&pake_out),
        },
    };
    if let Err(msg) = send_envelope(ws_sink, &pake_env).await {
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return None;
    }

    let peer_pake_bytes = match recv_envelope(
        ws_read,
        cmd_rx,
        ws_sink,
        Some(session_id),
        event_tx,
        repaint_ctx,
    )
    .await?
    {
        WireEnvelope {
            payload: WirePayload::PakeMessage { data_b64 },
            ..
        } => match BASE64_STANDARD.decode(&data_b64) {
            Ok(bytes) => bytes,
            Err(_) => {
                emit_protocol_error(ws_sink, Some(session_id.to_owned()), event_tx, repaint_ctx)
                    .await;
                return None;
            }
        },
        WireEnvelope {
            payload: WirePayload::Error { code },
            ..
        } => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: format_relay_error(&code),
                },
            );
            return None;
        }
        WireEnvelope {
            payload: WirePayload::SessionClosed { reason },
            ..
        } => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed { reason },
            );
            return None;
        }
        _ => {
            emit_protocol_error(ws_sink, Some(session_id.to_owned()), event_tx, repaint_ctx).await;
            return None;
        }
    };

    let mut channel = match handshake.finish(&peer_pake_bytes) {
        Ok(channel) => channel,
        Err(err) => {
            let _ = send_close(ws_sink, Some(session_id.to_owned()), "auth_failed").await;
            emit_auth_or_core_error(&err, event_tx, repaint_ctx);
            return None;
        }
    };

    let confirm_env = match channel.encrypt_key_confirm() {
        Ok(env) => env,
        Err(err) => {
            channel.close();
            let _ = send_close(ws_sink, Some(session_id.to_owned()), "internal_error").await;
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: err.to_string(),
                },
            );
            return None;
        }
    };

    if let Err(msg) = send_envelope(ws_sink, &confirm_env).await {
        channel.close();
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return None;
    }

    let peer_confirm_env = match recv_envelope(
        ws_read,
        cmd_rx,
        ws_sink,
        Some(session_id),
        event_tx,
        repaint_ctx,
    )
    .await?
    {
        env @ WireEnvelope {
            payload: WirePayload::EncryptedFrame { .. },
            ..
        } => env,
        WireEnvelope {
            payload: WirePayload::Error { code },
            ..
        } => {
            channel.close();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: format_relay_error(&code),
                },
            );
            return None;
        }
        WireEnvelope {
            payload: WirePayload::SessionClosed { reason },
            ..
        } => {
            channel.close();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed { reason },
            );
            return None;
        }
        _ => {
            channel.close();
            emit_protocol_error(ws_sink, Some(session_id.to_owned()), event_tx, repaint_ctx).await;
            return None;
        }
    };

    if let Err(err) = channel.verify_key_confirm(&peer_confirm_env) {
        channel.close();
        let _ = send_close(ws_sink, Some(session_id.to_owned()), "auth_failed").await;
        emit_auth_or_core_error(&err, event_tx, repaint_ctx);
        return None;
    }

    invite.clear();
    let sas = channel.sas().clone();
    emit_event(event_tx, repaint_ctx, SessionEvent::SasReady { sas });
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::AwaitingVerification),
    );

    Some(channel)
}

async fn run_sas_confirmation(
    channel: &mut SecureChannel,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> bool {
    let session_id = channel.session_id().to_owned();
    let mut local_confirmed = false;
    let mut peer_confirmed = false;

    while !(local_confirmed && peer_confirmed) {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::ConfirmSas) => {
                        if local_confirmed {
                            continue;
                        }
                        let frame = match channel.encrypt_frame(SAS_CONFIRM_PAYLOAD) {
                            Ok(env) => env,
                            Err(err) => {
                                let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
                                emit_event(
                                    event_tx,
                                    repaint_ctx,
                                    SessionEvent::Error {
                                        message: err.to_string(),
                                    },
                                );
                                return false;
                            }
                        };
                        if let Err(msg) = send_envelope(ws_sink, &frame).await {
                            emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
                            return false;
                        }
                        local_confirmed = true;
                    }
                    Some(SessionCommand::RejectSas) => {
                        let _ = send_close(ws_sink, Some(session_id), "sas_mismatch").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("sas_mismatch"),
                            },
                        );
                        return false;
                    }
                    Some(SessionCommand::Cancel) | None => {
                        let _ = send_close(ws_sink, Some(session_id), "user_cancelled").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("user_cancelled"),
                            },
                        );
                        return false;
                    }
                    Some(
                        SessionCommand::ApproveReceiverTransfer
                        | SessionCommand::ApproveSenderTransfer
                        | SessionCommand::CompleteReceiverWrite { .. }
                        | SessionCommand::FailReceiverWrite,
                    ) => {}
                }
            }
            ws_item = ws_read.next() => {
                let envelope = match parse_ws_item(ws_item) {
                    WsReadStep::Continue => continue,
                    WsReadStep::Closed => {
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("connection_closed"),
                            },
                        );
                        return false;
                    }
                    WsReadStep::Error(msg) => {
                        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
                        return false;
                    }
                    WsReadStep::Envelope(env) => env,
                };

                match envelope.payload {
                    WirePayload::EncryptedFrame { .. } => {
                        match channel.decrypt_frame(&envelope) {
                            Ok(mut plaintext) => {
                                let valid = plaintext.as_slice() == SAS_CONFIRM_PAYLOAD;
                                plaintext.fill(0);
                                if valid {
                                    peer_confirmed = true;
                                } else {
                                    emit_protocol_error(
                                        ws_sink,
                                        Some(session_id),
                                        event_tx,
                                        repaint_ctx,
                                    )
                                    .await;
                                    return false;
                                }
                            }
                            Err(err) => {
                                let _ = send_close(ws_sink, Some(session_id), "auth_failed").await;
                                emit_auth_or_core_error(&err, event_tx, repaint_ctx);
                                return false;
                            }
                        }
                    }
                    WirePayload::SessionClosed { reason } => {
                        emit_event(event_tx, repaint_ctx, SessionEvent::SessionClosed { reason });
                        return false;
                    }
                    WirePayload::Error { code } => {
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::Error {
                                message: format_relay_error(&code),
                            },
                        );
                        return false;
                    }
                    _ => {
                        emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
                        return false;
                    }
                }
            }
        }
    }

    true
}

async fn run_sender_transfer(
    package: TransferPackage,
    channel: &mut SecureChannel,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) {
    let mut package_guard = PackageClearGuard(Some(package));
    let session_id = channel.session_id().to_owned();

    let manifest_msg = {
        let Some(pkg) = package_guard.0.as_ref() else {
            return;
        };
        match manifest_from_package(pkg) {
            Ok(msg) => msg,
            Err(err) => {
                package_guard.clear();
                let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::Error {
                        message: err.to_string(),
                    },
                );
                return;
            }
        }
    };
    if let Err(msg) = send_encrypted_transfer_message(channel, ws_sink, &manifest_msg).await {
        package_guard.clear();
        let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return;
    }

    match recv_encrypted_transfer_message(
        channel,
        ws_sink,
        ws_read,
        cmd_rx,
        &session_id,
        event_tx,
        repaint_ctx,
    )
    .await
    {
        Some(InnerTransferMessage::ReceiverApproved) => {}
        Some(_) => {
            package_guard.clear();
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return;
        }
        None => {
            package_guard.clear();
            return;
        }
    }

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::AwaitingTransferAuth),
    );
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::ReceiverReadyForTransfer,
    );

    if !wait_for_sender_approval(ws_sink, ws_read, cmd_rx, &session_id, event_tx, repaint_ctx).await
    {
        package_guard.clear();
        return;
    }

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Transferring),
    );

    let bundle_msg = {
        let Some(pkg) = package_guard.0.as_ref() else {
            return;
        };
        match bundle_from_package(pkg) {
            Ok(msg) => msg,
            Err(err) => {
                package_guard.clear();
                let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::Error {
                        message: err.to_string(),
                    },
                );
                return;
            }
        }
    };
    let send_res = send_encrypted_transfer_message(channel, ws_sink, &bundle_msg).await;
    package_guard.clear();
    drop(bundle_msg);

    if let Err(msg) = send_res {
        let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return;
    }

    let applied_count = match recv_encrypted_transfer_message(
        channel,
        ws_sink,
        ws_read,
        cmd_rx,
        &session_id,
        event_tx,
        repaint_ctx,
    )
    .await
    {
        Some(InnerTransferMessage::TransferAck { applied_count }) => applied_count,
        Some(_) => {
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return;
        }
        None => return,
    };

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Completed),
    );
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::TransferCompleted { applied_count },
    );
    let _ = send_close(ws_sink, Some(session_id), "transfer_complete").await;
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Closed),
    );
}

async fn run_receiver_transfer(
    channel: &mut SecureChannel,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) {
    let session_id = channel.session_id().to_owned();

    let expected_keys = match recv_encrypted_transfer_message(
        channel,
        ws_sink,
        ws_read,
        cmd_rx,
        &session_id,
        event_tx,
        repaint_ctx,
    )
    .await
    {
        Some(InnerTransferMessage::Manifest { keys }) if !keys.is_empty() => {
            let expected = keys.clone();
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::ManifestReceived { keys },
            );
            expected
        }
        Some(_) => {
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return;
        }
        None => return,
    };

    if !wait_for_receiver_approval(ws_sink, ws_read, cmd_rx, &session_id, event_tx, repaint_ctx)
        .await
    {
        return;
    }

    if let Err(msg) =
        send_encrypted_transfer_message(channel, ws_sink, &InnerTransferMessage::ReceiverApproved)
            .await
    {
        let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return;
    }

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::AwaitingTransferAuth),
    );

    let entries = match recv_encrypted_transfer_message(
        channel,
        ws_sink,
        ws_read,
        cmd_rx,
        &session_id,
        event_tx,
        repaint_ctx,
    )
    .await
    {
        Some(InnerTransferMessage::TransferBundle { entries }) => {
            if validate_bundle_matches_manifest(&expected_keys, &entries).is_err() {
                emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
                return;
            }
            entries
                .into_iter()
                .map(TransferItem::into_secret_entry)
                .collect::<Vec<SecretEntry>>()
        }
        Some(_) => {
            emit_protocol_error(ws_sink, Some(session_id), event_tx, repaint_ctx).await;
            return;
        }
        None => return,
    };

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Transferring),
    );
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::BundleReceived { entries },
    );

    let Some(applied_count) =
        wait_for_receiver_write(ws_sink, ws_read, cmd_rx, &session_id, event_tx, repaint_ctx).await
    else {
        return;
    };

    if let Err(msg) = send_encrypted_transfer_message(
        channel,
        ws_sink,
        &InnerTransferMessage::TransferAck { applied_count },
    )
    .await
    {
        let _ = send_close(ws_sink, Some(session_id), "internal_error").await;
        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
        return;
    }

    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Completed),
    );
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::TransferCompleted { applied_count },
    );
    let _ = send_close(ws_sink, Some(session_id), "transfer_complete").await;
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::StateChanged(SessionState::Closed),
    );
}

async fn wait_for_sender_approval(
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    session_id: &str,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> bool {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::ApproveSenderTransfer) => return true,
                    Some(SessionCommand::Cancel) | None => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "user_cancelled").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("user_cancelled"),
                            },
                        );
                        return false;
                    }
                    Some(SessionCommand::RejectSas) => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "sas_mismatch").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("sas_mismatch"),
                            },
                        );
                        return false;
                    }
                    Some(
                        SessionCommand::ConfirmSas
                        | SessionCommand::ApproveReceiverTransfer
                        | SessionCommand::CompleteReceiverWrite { .. }
                        | SessionCommand::FailReceiverWrite,
                    ) => {}
                }
            }
            ws_item = ws_read.next() => {
                if !handle_idle_ws_item(ws_item, ws_sink, session_id, event_tx, repaint_ctx).await {
                    return false;
                }
            }
        }
    }
}

async fn wait_for_receiver_approval(
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    session_id: &str,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> bool {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::ApproveReceiverTransfer) => return true,
                    Some(SessionCommand::Cancel) | None => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "user_cancelled").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("user_cancelled"),
                            },
                        );
                        return false;
                    }
                    Some(SessionCommand::RejectSas) => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "sas_mismatch").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("sas_mismatch"),
                            },
                        );
                        return false;
                    }
                    Some(
                        SessionCommand::ConfirmSas
                        | SessionCommand::ApproveSenderTransfer
                        | SessionCommand::CompleteReceiverWrite { .. }
                        | SessionCommand::FailReceiverWrite,
                    ) => {}
                }
            }
            ws_item = ws_read.next() => {
                if !handle_idle_ws_item(ws_item, ws_sink, session_id, event_tx, repaint_ctx).await {
                    return false;
                }
            }
        }
    }
}

async fn wait_for_receiver_write(
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    session_id: &str,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<usize> {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::CompleteReceiverWrite { applied_count }) => {
                        return Some(applied_count);
                    }
                    Some(SessionCommand::FailReceiverWrite) => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "write_failed").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("write_failed"),
                            },
                        );
                        return None;
                    }
                    Some(SessionCommand::Cancel) | None => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "user_cancelled").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("user_cancelled"),
                            },
                        );
                        return None;
                    }
                    Some(SessionCommand::RejectSas) => {
                        let _ = send_close(ws_sink, Some(session_id.to_owned()), "sas_mismatch").await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("sas_mismatch"),
                            },
                        );
                        return None;
                    }
                    Some(
                        SessionCommand::ConfirmSas
                        | SessionCommand::ApproveReceiverTransfer
                        | SessionCommand::ApproveSenderTransfer,
                    ) => {}
                }
            }
            ws_item = ws_read.next() => {
                if !handle_idle_ws_item(ws_item, ws_sink, session_id, event_tx, repaint_ctx).await {
                    return None;
                }
            }
        }
    }
}

async fn handle_idle_ws_item(
    ws_item: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    ws_sink: &mut WsSink,
    session_id: &str,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> bool {
    match parse_ws_item(ws_item) {
        WsReadStep::Continue => true,
        WsReadStep::Closed => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed {
                    reason: String::from("connection_closed"),
                },
            );
            false
        }
        WsReadStep::Error(msg) => {
            emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
            false
        }
        WsReadStep::Envelope(env) => match env.payload {
            WirePayload::SessionClosed { reason } => {
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::SessionClosed { reason },
                );
                false
            }
            WirePayload::Error { code } => {
                emit_event(
                    event_tx,
                    repaint_ctx,
                    SessionEvent::Error {
                        message: format_relay_error(&code),
                    },
                );
                false
            }
            _ => {
                emit_protocol_error(ws_sink, Some(session_id.to_owned()), event_tx, repaint_ctx)
                    .await;
                false
            }
        },
    }
}

async fn send_encrypted_transfer_message(
    channel: &mut SecureChannel,
    ws_sink: &mut WsSink,
    msg: &InnerTransferMessage,
) -> Result<(), String> {
    let mut plaintext = encode_transfer_message(msg).map_err(|err| err.to_string())?;
    let encrypted = channel.encrypt_frame(&plaintext);
    wipe_bytes(&mut plaintext);
    let envelope = encrypted.map_err(|err| err.to_string())?;
    send_envelope(ws_sink, &envelope).await
}

async fn recv_encrypted_transfer_message(
    channel: &mut SecureChannel,
    ws_sink: &mut WsSink,
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    session_id: &str,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<InnerTransferMessage> {
    let envelope = recv_envelope(
        ws_read,
        cmd_rx,
        ws_sink,
        Some(session_id),
        event_tx,
        repaint_ctx,
    )
    .await?;

    match envelope.payload {
        WirePayload::EncryptedFrame { .. } => match channel.decrypt_frame(&envelope) {
            Ok(mut decrypted) => {
                let decoded = decode_transfer_message(&mut decrypted);
                wipe_bytes(&mut decrypted);
                match decoded {
                    Ok(msg) => Some(msg),
                    Err(_) => {
                        emit_protocol_error(
                            ws_sink,
                            Some(session_id.to_owned()),
                            event_tx,
                            repaint_ctx,
                        )
                        .await;
                        None
                    }
                }
            }
            Err(err) => {
                let _ = send_close(ws_sink, Some(session_id.to_owned()), "auth_failed").await;
                emit_auth_or_core_error(&err, event_tx, repaint_ctx);
                None
            }
        },
        WirePayload::SessionClosed { reason } => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::SessionClosed { reason },
            );
            None
        }
        WirePayload::Error { code } => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: format_relay_error(&code),
                },
            );
            None
        }
        _ => {
            emit_protocol_error(ws_sink, Some(session_id.to_owned()), event_tx, repaint_ctx).await;
            None
        }
    }
}

struct PackageClearGuard(Option<TransferPackage>);

impl PackageClearGuard {
    fn clear(&mut self) {
        if let Some(pkg) = self.0.as_mut() {
            pkg.clear();
        }
        self.0 = None;
    }

    fn take(&mut self) -> Option<TransferPackage> {
        self.0.take()
    }
}

impl Drop for PackageClearGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

fn wipe_bytes(buf: &mut Vec<u8>) {
    buf.fill(0);
    std::hint::black_box(buf.as_slice());
    buf.clear();
}

enum WsReadStep {
    Continue,
    Closed,
    Error(String),
    Envelope(WireEnvelope),
}

fn parse_ws_item(
    item: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> WsReadStep {
    let Some(msg_result) = item else {
        return WsReadStep::Closed;
    };

    let msg = match msg_result {
        Ok(m) => m,
        Err(err) => {
            return WsReadStep::Error(format!("Error en la conexión WebSocket: {err}"));
        }
    };

    match msg {
        Message::Ping(_) | Message::Pong(_) => WsReadStep::Continue,
        Message::Close(_) => WsReadStep::Closed,
        Message::Binary(_) => WsReadStep::Error(String::from(
            "El relay envió una trama binaria no soportada.",
        )),
        Message::Frame(_) => WsReadStep::Continue,
        Message::Text(text) => {
            let raw = text.as_str();
            if raw.len() > MAX_PAYLOAD_BYTES {
                return WsReadStep::Error(String::from(
                    "El mensaje recibido excede el límite máximo de bytes.",
                ));
            }
            let envelope: WireEnvelope = match serde_json::from_str(raw) {
                Ok(env) => env,
                Err(_) => {
                    return WsReadStep::Error(String::from(
                        "Mensaje del protocolo con formato JSON inválido.",
                    ));
                }
            };
            if let Err(err) = validate_envelope(&envelope, raw.len()) {
                return WsReadStep::Error(err.to_string());
            }
            WsReadStep::Envelope(envelope)
        }
    }
}

async fn recv_envelope(
    ws_read: &mut WsRead,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    ws_sink: &mut WsSink,
    session_id: Option<&str>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) -> Option<WireEnvelope> {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::Cancel) | None => {
                        let _ = send_close(
                            ws_sink,
                            session_id.map(str::to_owned),
                            "user_cancelled",
                        )
                        .await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("user_cancelled"),
                            },
                        );
                        return None;
                    }
                    Some(SessionCommand::RejectSas) => {
                        let _ = send_close(
                            ws_sink,
                            session_id.map(str::to_owned),
                            "sas_mismatch",
                        )
                        .await;
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("sas_mismatch"),
                            },
                        );
                        return None;
                    }
                    Some(
                        SessionCommand::ConfirmSas
                        | SessionCommand::ApproveReceiverTransfer
                        | SessionCommand::ApproveSenderTransfer
                        | SessionCommand::CompleteReceiverWrite { .. }
                        | SessionCommand::FailReceiverWrite,
                    ) => {}
                }
            }
            ws_item = ws_read.next() => {
                match parse_ws_item(ws_item) {
                    WsReadStep::Continue => continue,
                    WsReadStep::Closed => {
                        emit_event(
                            event_tx,
                            repaint_ctx,
                            SessionEvent::SessionClosed {
                                reason: String::from("connection_closed"),
                            },
                        );
                        return None;
                    }
                    WsReadStep::Error(msg) => {
                        emit_event(event_tx, repaint_ctx, SessionEvent::Error { message: msg });
                        return None;
                    }
                    WsReadStep::Envelope(env) => return Some(env),
                }
            }
        }
    }
}

async fn send_envelope(ws_sink: &mut WsSink, envelope: &WireEnvelope) -> Result<(), String> {
    let json = serde_json::to_string(envelope)
        .map_err(|_| String::from("No se pudo serializar el mensaje del protocolo."))?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(String::from(
            "El mensaje excede el límite máximo permitido por el protocolo.",
        ));
    }
    ws_sink
        .send(Message::text(json))
        .await
        .map_err(|err| format!("Error al enviar datos al relay: {err}"))
}

async fn send_close(
    ws_sink: &mut WsSink,
    session_id: Option<String>,
    reason: &str,
) -> Result<(), String> {
    let envelope = WireEnvelope {
        version: PROTOCOL_VERSION,
        session_id,
        payload: WirePayload::SessionClosed {
            reason: reason.to_owned(),
        },
    };
    send_envelope(ws_sink, &envelope).await
}

async fn emit_protocol_error(
    ws_sink: &mut WsSink,
    session_id: Option<String>,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) {
    let _ = send_close(ws_sink, session_id, "protocol_error").await;
    emit_event(
        event_tx,
        repaint_ctx,
        SessionEvent::Error {
            message: String::from("Se recibió un mensaje inesperado del protocolo."),
        },
    );
}

fn emit_auth_or_core_error(
    err: &CoreError,
    event_tx: &std::sync::mpsc::Sender<SessionEvent>,
    repaint_ctx: Option<&egui::Context>,
) {
    match err {
        CoreError::AuthenticationFailed
        | CoreError::PakeFailed
        | CoreError::ReplayDetected { .. } => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::AuthFailed {
                    message: String::from(
                        "Verificación criptográfica fallida: código incorrecto o manipulación detectada.",
                    ),
                },
            );
        }
        _ => {
            emit_event(
                event_tx,
                repaint_ctx,
                SessionEvent::Error {
                    message: err.to_string(),
                },
            );
        }
    }
}

fn format_relay_error(code: &str) -> String {
    match code {
        "session_not_found" => String::from("La sesión no existe o ya fue cerrada en el relay."),
        "session_full" => String::from("La sesión ya tiene dos participantes conectados."),
        "session_expired" => String::from("La sesión expiró por tiempo límite (TTL)."),
        "invalid_session_id" => String::from("Identificador de sesión inválido."),
        "pake_limit_exceeded" => String::from("Se excedió el límite de mensajes PAKE en el relay."),
        "rate_limited" => String::from("Límite de tasa alcanzado en el relay; intenta más tarde."),
        "server_busy" => String::from("El relay alcanzó su capacidad máxima de salas."),
        "peer_not_connected" => String::from("El par aún no se ha conectado a la sesión."),
        _ => format!("El relay reportó un error ({code})."),
    }
}

fn clear_invite(invite: &mut Option<InviteCode>) {
    if let Some(mut code) = invite.take() {
        code.clear();
    }
}
