//! Ephemeral blind WebSocket relay server for EnvDrop v1 sessions.

pub mod config;
pub mod rate_limit;
pub mod room;
pub mod ws;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::{any, get};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::config::RelayConfig;
use crate::rate_limit::IpRateLimiter;
use crate::room::RoomManager;

/// Shared in-memory relay state injected into Axum route handlers.
#[derive(Debug)]
pub struct RelayState {
    /// Active relay configuration.
    pub config: RelayConfig,
    /// In-memory 2-peer room registry.
    pub rooms: RoomManager,
    /// Per-IP WebSocket upgrade rate limiter.
    pub ip_limiter: IpRateLimiter,
}

impl RelayState {
    /// Constructs a new [`RelayState`] from the provided [`RelayConfig`].
    pub fn new(config: RelayConfig) -> Self {
        let ip_limiter = IpRateLimiter::new(config.ip_rate_limit_per_min);
        Self {
            config,
            rooms: RoomManager::new(),
            ip_limiter,
        }
    }
}

/// Builds the Axum router exposing `/health` and `/ws`.
pub fn build_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/health", get(ws::health_handler))
        .route("/ws", any(ws::ws_handler))
        .with_state(state)
}

/// Spawns a periodic background task that reaps expired rooms from memory.
pub fn spawn_reaper(state: Arc<RelayState>) -> JoinHandle<()> {
    let interval_duration = state.config.cleanup_interval;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval_duration);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let reaped = state.rooms.reap_expired_rooms();
            if reaped > 0 {
                tracing::info!(reaped, "reaped expired relay rooms");
            }
        }
    })
}

/// Serves the relay HTTP/WebSocket router on `listener` until `shutdown` resolves.
pub async fn serve_on_listener<F>(
    listener: TcpListener,
    state: Arc<RelayState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let reaper_handle = spawn_reaper(Arc::clone(&state));
    let app = build_router(Arc::clone(&state));
    let shutdown_state = Arc::clone(&state);

    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        shutdown_state.rooms.close_all_rooms("server_shutdown");
    })
    .await;

    reaper_handle.abort();
    let _ = reaper_handle.await;
    result
}

/// Binds a TCP listener from `config.bind_addr` and serves until termination signal.
pub async fn bind_and_serve(config: RelayConfig) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let state = Arc::new(RelayState::new(config));
    serve_on_listener(listener, state, shutdown_signal()).await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
