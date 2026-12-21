//! Error types for the `hwfleet-oob` service layer.

use thiserror::Error;

use hwfleet_oob_core::TargetName;
use hwfleet_oob_dash::DashError;

/// Errors returned by [`crate::OobService`] and configuration validation.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// Request named a target that is not configured.
    #[error("unknown target {0}")]
    TargetUnknown(TargetName),

    /// The controller client call failed.
    #[error(transparent)]
    Dash(#[from] DashError),

    /// The safety gate refused a power change (policy disabled or unconfirmed).
    #[error(transparent)]
    Safety(#[from] hwfleet_oob_core::OobError),

    /// Configuration failed validation.
    #[error("configuration error: {0}")]
    Config(String),
}
