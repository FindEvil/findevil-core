//! Parse errors for the clean-room registry hive reader.

use thiserror::Error;

/// Errors from the hive reader.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input is too short to contain a REGF header signature.
    #[error("hive buffer too short for REGF header")]
    TooShort,
    /// Missing or unexpected magic at a required offset.
    #[error("invalid signature at offset {offset:#x}: expected {expected}, found {found:?}")]
    BadSignature {
        offset: usize,
        expected: &'static str,
        found: [u8; 4],
    },
    /// I/O failure while reading a hive path (CLI).
    #[error("io error: {0}")]
    Io(String),
}
