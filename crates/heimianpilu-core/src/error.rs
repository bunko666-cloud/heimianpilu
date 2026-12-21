use thiserror::Error;

#[derive(Debug, Error)]
pub enum HmpError {
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("invalid format: {0}")]
    InvalidFormat(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("replay detected: {0}")]
    ReplayDetected(String),

    #[error("epoch mismatch: {0}")]
    EpochMismatch(String),

    #[error("tampered payload: {0}")]
    TamperedPayload(String),

    #[error("skipped key limit exceeded: {0}")]
    SkippedKeyLimit(String),
}

pub type Result<T> = std::result::Result<T, HmpError>;
