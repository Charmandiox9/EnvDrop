//! Runtime configuration for the EnvDrop ephemeral WebSocket relay.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use envdrop_core::limits::{MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, SESSION_TTL_SECS};

/// Runtime settings controlling relay binding, TTLs, limits, and proxy trust.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Socket address to bind the HTTP/WebSocket listener on.
    pub bind_addr: SocketAddr,
    /// Maximum lifetime of an active relay room.
    pub session_ttl: Duration,
    /// Hard timeout on a single WebSocket connection.
    pub max_connection_duration: Duration,
    /// Maximum number of concurrent active rooms held in memory.
    pub max_rooms: usize,
    /// Maximum WebSocket upgrade attempts permitted per client IP per minute.
    pub ip_rate_limit_per_min: u32,
    /// Maximum inbound WebSocket frames permitted per connection per second.
    pub session_msg_rate_limit_per_sec: u32,
    /// Maximum number of PAKE messages permitted in a single room across both peers.
    pub max_pake_messages_per_session: u32,
    /// Maximum allowed WebSocket frame/payload size in bytes.
    pub max_payload_bytes: usize,
    /// Whether to trust `X-Real-IP` / `X-Forwarded-For` headers when resolving client IP.
    pub trust_proxy_headers: bool,
    /// Interval between background expired-room sweeps.
    pub cleanup_interval: Duration,
    /// Bounded outbound message queue capacity per connected WebSocket client.
    pub channel_capacity: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            session_ttl: Duration::from_secs(SESSION_TTL_SECS),
            max_connection_duration: Duration::from_secs(SESSION_TTL_SECS + 30),
            max_rooms: 1024,
            ip_rate_limit_per_min: 60,
            session_msg_rate_limit_per_sec: 20,
            max_pake_messages_per_session: u32::from(MAX_PAKE_ATTEMPTS) * 2,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            trust_proxy_headers: false,
            cleanup_interval: Duration::from_secs(10),
            channel_capacity: 32,
        }
    }
}

impl RelayConfig {
    /// Loads relay configuration from environment variables, falling back safely to defaults.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut config = Self::default();

        if let Some(val) = lookup("ENVDROP_RELAY_BIND")
            && let Some(parsed) = parse_env_value::<SocketAddr>("ENVDROP_RELAY_BIND", &val)
        {
            config.bind_addr = parsed;
        } else if let Some(val) = lookup("PORT")
            && let Some(port) = parse_env_value::<u16>("PORT", &val)
            && port > 0
        {
            config.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        }

        if let Some(val) = lookup("ENVDROP_SESSION_TTL_SECS")
            && let Some(secs) = parse_env_value::<u64>("ENVDROP_SESSION_TTL_SECS", &val)
        {
            config.session_ttl = Duration::from_secs(secs.clamp(1, SESSION_TTL_SECS));
        }

        if let Some(val) = lookup("ENVDROP_MAX_CONN_SECS")
            && let Some(secs) = parse_env_value::<u64>("ENVDROP_MAX_CONN_SECS", &val)
        {
            config.max_connection_duration =
                Duration::from_secs(secs.clamp(1, SESSION_TTL_SECS + 60));
        }

        if let Some(val) = lookup("ENVDROP_MAX_ROOMS")
            && let Some(rooms) = parse_env_value::<usize>("ENVDROP_MAX_ROOMS", &val)
        {
            config.max_rooms = rooms.max(1);
        }

        if let Some(val) = lookup("ENVDROP_IP_RATE_LIMIT")
            && let Some(limit) = parse_env_value::<u32>("ENVDROP_IP_RATE_LIMIT", &val)
        {
            config.ip_rate_limit_per_min = limit.max(1);
        }

        if let Some(val) = lookup("ENVDROP_SESSION_MSG_RATE")
            && let Some(limit) = parse_env_value::<u32>("ENVDROP_SESSION_MSG_RATE", &val)
        {
            config.session_msg_rate_limit_per_sec = limit.max(1);
        }

        if let Some(val) = lookup("ENVDROP_TRUST_PROXY")
            && let Some(trusted) = parse_bool_flag("ENVDROP_TRUST_PROXY", &val)
        {
            config.trust_proxy_headers = trusted;
        }

        config.max_payload_bytes = config.max_payload_bytes.min(MAX_PAYLOAD_BYTES);
        config
    }
}

fn parse_env_value<T: FromStr>(var_name: &str, raw: &str) -> Option<T> {
    match raw.trim().parse::<T>() {
        Ok(value) => Some(value),
        Err(_) => {
            tracing::warn!(
                env_var = var_name,
                "invalid relay config value; using default"
            );
            None
        }
    }
}

fn parse_bool_flag(var_name: &str, raw: &str) -> Option<bool> {
    let trimmed = raw.trim();
    if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        tracing::warn!(
            env_var = var_name,
            "invalid boolean relay config value; using default"
        );
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use envdrop_core::limits::{MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, SESSION_TTL_SECS};

    use super::RelayConfig;

    #[test]
    fn default_config_matches_protocol_limits() {
        let cfg = RelayConfig::default();
        assert_eq!(
            cfg.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );
        assert_eq!(cfg.session_ttl, Duration::from_secs(SESSION_TTL_SECS));
        assert_eq!(
            cfg.max_connection_duration,
            Duration::from_secs(SESSION_TTL_SECS + 30)
        );
        assert_eq!(cfg.max_rooms, 1024);
        assert_eq!(cfg.ip_rate_limit_per_min, 60);
        assert_eq!(cfg.session_msg_rate_limit_per_sec, 20);
        assert_eq!(
            cfg.max_pake_messages_per_session,
            u32::from(MAX_PAKE_ATTEMPTS) * 2
        );
        assert_eq!(cfg.max_payload_bytes, MAX_PAYLOAD_BYTES);
        assert!(!cfg.trust_proxy_headers);
        assert_eq!(cfg.cleanup_interval, Duration::from_secs(10));
        assert_eq!(cfg.channel_capacity, 32);
    }

    #[test]
    fn from_lookup_parses_clamps_and_falls_back() {
        let mut vars = HashMap::new();
        vars.insert("ENVDROP_RELAY_BIND", "0.0.0.0:9090");
        vars.insert("ENVDROP_SESSION_TTL_SECS", "9999");
        vars.insert("ENVDROP_MAX_CONN_SECS", "0");
        vars.insert("ENVDROP_MAX_ROOMS", "0");
        vars.insert("ENVDROP_IP_RATE_LIMIT", "120");
        vars.insert("ENVDROP_SESSION_MSG_RATE", "invalid");
        vars.insert("ENVDROP_TRUST_PROXY", "true");

        let cfg = RelayConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned()));
        assert_eq!(cfg.bind_addr, "0.0.0.0:9090".parse().expect("valid addr"));
        assert_eq!(cfg.session_ttl, Duration::from_secs(SESSION_TTL_SECS));
        assert_eq!(cfg.max_connection_duration, Duration::from_secs(1));
        assert_eq!(cfg.max_rooms, 1);
        assert_eq!(cfg.ip_rate_limit_per_min, 120);
        assert_eq!(cfg.session_msg_rate_limit_per_sec, 20);
        assert!(cfg.trust_proxy_headers);
    }

    #[test]
    fn port_fallback_and_precedence_with_relay_bind() {
        let mut only_port = HashMap::new();
        only_port.insert("PORT", "4321");
        let cfg_port = RelayConfig::from_lookup(|k| only_port.get(k).map(|v| (*v).to_owned()));
        assert_eq!(
            cfg_port.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4321)
        );

        let mut zero_port = HashMap::new();
        zero_port.insert("PORT", "0");
        let cfg_zero = RelayConfig::from_lookup(|k| zero_port.get(k).map(|v| (*v).to_owned()));
        assert_eq!(
            cfg_zero.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );

        let mut bad_port = HashMap::new();
        bad_port.insert("PORT", "not_a_port");
        let cfg_bad = RelayConfig::from_lookup(|k| bad_port.get(k).map(|v| (*v).to_owned()));
        assert_eq!(
            cfg_bad.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );

        let mut both = HashMap::new();
        both.insert("ENVDROP_RELAY_BIND", "127.0.0.1:9191");
        both.insert("PORT", "4321");
        let cfg_both = RelayConfig::from_lookup(|k| both.get(k).map(|v| (*v).to_owned()));
        assert_eq!(
            cfg_both.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9191)
        );
    }
}
