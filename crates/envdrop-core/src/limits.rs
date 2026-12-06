//! Protocol and resource limits shared across EnvDrop crates.

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default time-to-live for an active relay session in seconds.
pub const SESSION_TTL_SECS: u64 = 300;

/// Maximum permitted serialized wire payload size in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum number of PAKE verification attempts before session termination.
pub const MAX_PAKE_ATTEMPTS: u8 = 5;

/// Maximum number of environment variables permitted in a single transfer.
pub const MAX_VARIABLES: usize = 512;

/// Maximum permitted length of an environment variable key in bytes.
pub const MAX_KEY_LEN: usize = 256;

/// Maximum permitted length of an environment variable value in bytes.
pub const MAX_VALUE_LEN: usize = 64 * 1024;

/// Length of a raw random session identifier in bytes.
pub const SESSION_ID_BYTES: usize = 16;

/// Maximum permitted size of an `.env` file on disk in bytes.
pub const MAX_ENV_FILE_BYTES: u64 = 256 * 1024;
