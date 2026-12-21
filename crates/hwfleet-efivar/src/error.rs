//! Crate-level errors for efivarfs access.

use std::path::PathBuf;

/// Failures while reading one efivarfs variable.
#[derive(Debug, thiserror::Error)]
pub enum EfivarError {
    #[error("read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("read {path}: file is {len} bytes, shorter than the 4-byte attribute header")]
    TooShort { path: PathBuf, len: u64 },
    #[error("read {path}: payload is empty after the attribute header")]
    EmptyPayload { path: PathBuf },
    #[error("read {path}: payload exceeds the {max} byte limit")]
    TooLarge { path: PathBuf, max: u64 },
}
