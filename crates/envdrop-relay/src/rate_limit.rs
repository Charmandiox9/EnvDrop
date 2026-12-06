//! In-memory sliding/fixed-window rate limiters for client IPs and WebSocket sessions.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IP_WINDOW: Duration = Duration::from_secs(60);
const SESSION_WINDOW: Duration = Duration::from_secs(1);
const IP_EVICTION_THRESHOLD: usize = 2048;

#[derive(Debug, Clone, Copy)]
struct WindowEntry {
    window_start: Instant,
    count: u32,
}

/// Per-IP rate limiter enforcing a maximum request count per 60-second window.
#[derive(Debug)]
pub struct IpRateLimiter {
    max_per_min: u32,
    entries: Mutex<HashMap<IpAddr, WindowEntry>>,
}

impl IpRateLimiter {
    /// Creates a new IP rate limiter allowing up to `max_per_min` requests per minute.
    pub fn new(max_per_min: u32) -> Self {
        Self {
            max_per_min,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `ip` is within the per-minute limit and records this attempt.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.max_per_min == 0 {
            return false;
        }

        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() > IP_EVICTION_THRESHOLD {
            entries.retain(|_, entry| now.duration_since(entry.window_start) < IP_WINDOW);
        }

        match entries.get_mut(&ip) {
            Some(entry) if now.duration_since(entry.window_start) < IP_WINDOW => {
                if entry.count >= self.max_per_min {
                    false
                } else {
                    entry.count += 1;
                    true
                }
            }
            Some(entry) => {
                entry.window_start = now;
                entry.count = 1;
                true
            }
            None => {
                entries.insert(
                    ip,
                    WindowEntry {
                        window_start: now,
                        count: 1,
                    },
                );
                true
            }
        }
    }

    #[cfg(test)]
    fn tracked_len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Per-connection rate limiter enforcing a maximum inbound message count per second.
#[derive(Debug)]
pub struct SessionRateLimiter {
    max_per_sec: u32,
    window_start: Instant,
    count: u32,
}

impl SessionRateLimiter {
    /// Creates a new session rate limiter allowing up to `max_per_sec` frames per second.
    pub fn new(max_per_sec: u32) -> Self {
        Self {
            max_per_sec,
            window_start: Instant::now(),
            count: 0,
        }
    }

    /// Returns `true` if the current message is within the per-second limit.
    pub fn allow(&mut self) -> bool {
        self.allow_at(Instant::now())
    }

    fn allow_at(&mut self, now: Instant) -> bool {
        if self.max_per_sec == 0 {
            return false;
        }

        if now.duration_since(self.window_start) >= SESSION_WINDOW {
            self.window_start = now;
            self.count = 1;
            return true;
        }

        if self.count >= self.max_per_sec {
            false
        } else {
            self.count += 1;
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{IP_EVICTION_THRESHOLD, IpRateLimiter, SessionRateLimiter};

    #[test]
    fn ip_rate_limiter_allows_rejects_and_resets_window() {
        let limiter = IpRateLimiter::new(2);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let start = Instant::now();

        assert!(limiter.allow_at(ip, start));
        assert!(limiter.allow_at(ip, start + Duration::from_secs(10)));
        assert!(!limiter.allow_at(ip, start + Duration::from_secs(20)));

        // After 60 seconds, the window resets.
        assert!(limiter.allow_at(ip, start + Duration::from_secs(60)));
    }

    #[test]
    fn ip_rate_limiter_evicts_stale_entries_above_threshold() {
        let limiter = IpRateLimiter::new(5);
        let start = Instant::now();

        for idx in 0..=(IP_EVICTION_THRESHOLD + 5) {
            let octets = (idx as u32).to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
            assert!(limiter.allow_at(ip, start));
        }

        assert!(limiter.tracked_len() > IP_EVICTION_THRESHOLD);

        let after_window = start + Duration::from_secs(61);
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(limiter.allow_at(fresh_ip, after_window));
        assert_eq!(limiter.tracked_len(), 1);
    }

    #[test]
    fn session_rate_limiter_enforces_per_second_cap_and_resets() {
        let start = Instant::now();
        let mut limiter = SessionRateLimiter {
            max_per_sec: 3,
            window_start: start,
            count: 0,
        };

        assert!(limiter.allow_at(start));
        assert!(limiter.allow_at(start + Duration::from_millis(200)));
        assert!(limiter.allow_at(start + Duration::from_millis(500)));
        assert!(!limiter.allow_at(start + Duration::from_millis(900)));

        assert!(limiter.allow_at(start + Duration::from_secs(1)));
    }
}
