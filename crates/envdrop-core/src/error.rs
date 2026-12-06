//! Error types for core protocol validation, key validation, and file policy enforcement.

use thiserror::Error;

/// Errors returned by `envdrop-core` validation and policy enforcement functions.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Wire envelope version does not match the supported protocol version.
    #[error("unsupported protocol version {found} (expected {expected})")]
    UnsupportedProtocolVersion { found: u16, expected: u16 },

    /// Wire payload exceeds the configured byte limit.
    #[error("payload size {size} bytes exceeds maximum of {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },

    /// Encrypted frame sequence number is invalid (for example, zero).
    #[error("invalid encrypted frame sequence number {seq}")]
    InvalidSequenceNumber { seq: u64 },

    /// Session identifier does not match the expected 32-character hex format.
    #[error("invalid session identifier format")]
    InvalidSessionId,

    /// Environment variable key violates format or length constraints.
    #[error("invalid environment variable key: {0}")]
    InvalidKeyName(&'static str),

    /// Path contains parent directory (`..`) traversal components.
    #[error("path traversal component rejected")]
    PathTraversalRejected,

    /// Target or parent path is a symbolic link.
    #[error("symbolic link path rejected")]
    SymlinkRejected,

    /// Target path is not a regular file or lacks a valid file name/parent directory.
    #[error("non-regular file path rejected")]
    NonRegularFileRejected,

    /// File exceeds the maximum allowed byte size.
    #[error("file size {size} bytes exceeds maximum of {max} bytes")]
    FileTooLarge { size: u64, max: u64 },

    /// Variable count exceeds the configured transfer or file limit.
    #[error("variable count {count} exceeds maximum of {max}")]
    TooManyVariables { count: usize, max: usize },

    /// Single environment variable value exceeds the configured byte limit.
    #[error("value on line {line} has size {size} bytes, exceeding maximum of {max} bytes")]
    ValueTooLarge {
        line: usize,
        size: usize,
        max: usize,
    },

    /// `.env` file syntax or encoding error at the specified 1-based line number.
    #[error("invalid .env syntax on line {line}: {reason}")]
    EnvParseError { line: usize, reason: &'static str },

    /// Attempted to construct a transfer package with no selected variables.
    #[error("cannot prepare transfer package with zero selected variables")]
    EmptyTransferPackage,

    /// Invitation code or URI failed format or length validation.
    #[error("invalid invitation format")]
    InvalidInvitation,

    /// Cryptographic random number generation failed.
    #[error("cryptographic randomness unavailable")]
    RandomnessUnavailable,

    /// SPAKE2 password-authenticated key exchange handshake failed.
    #[error("PAKE handshake failed")]
    PakeFailed,

    /// Maximum number of PAKE authentication attempts was exceeded.
    #[error("maximum PAKE authentication attempts ({max}) exceeded")]
    PakeAttemptsExceeded { max: u8 },

    /// Session key derivation via HKDF-SHA256 failed.
    #[error("key derivation failed")]
    KeyDerivationFailed,

    /// Authenticated encryption failed or the secure channel is closed.
    #[error("authenticated encryption failed")]
    EncryptionFailed,

    /// Authenticated decryption or key confirmation failed.
    #[error("authenticated decryption failed")]
    AuthenticationFailed,

    /// Encrypted frame sequence number was replayed or received out of order.
    #[error(
        "replay or out-of-order frame detected (received seq {received}, last accepted {last_accepted})"
    )]
    ReplayDetected { received: u64, last_accepted: u64 },

    /// Encrypted wire frame encoding or field lengths are invalid.
    #[error("invalid encrypted frame encoding")]
    InvalidFrameEncoding,

    /// Encrypted frame sequence counter reached its maximum value.
    #[error("sequence counter exhausted")]
    SequenceExhausted,

    /// Destination file already exists when overwrite is disallowed.
    #[error("destination file already exists")]
    DestinationAlreadyExists,

    /// Applying restrictive filesystem permissions to the staged file failed.
    #[error("failed to apply restrictive file permissions")]
    PermissionHardeningFailed,

    /// Encrypted inner transfer message payload failed structural or policy validation.
    #[error("invalid transfer payload")]
    InvalidTransferPayload,

    /// Underlying filesystem I/O error.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}
