//! Error types for the DMTF DASH WS-Management client.

use thiserror::Error;

/// Errors returned by [`crate::DashClient`] and its wire codecs.
#[derive(Debug, Error)]
pub enum DashError {
    /// Configured endpoint URL was invalid or used an unsupported scheme.
    #[error("invalid DASH endpoint {endpoint:?}: {reason}")]
    InvalidEndpoint {
        /// Rejected endpoint string.
        endpoint: String,
        /// Validation failure reason.
        reason: &'static str,
    },

    /// Transport or TLS error from `reqwest`.
    ///
    /// Boxed to keep `Result<_, DashError>` compact.
    #[error("HTTP transport error: {0}")]
    Http(Box<reqwest::Error>),

    /// Controller returned an unexpected HTTP status code.
    #[error("DASH controller returned HTTP {status}: {detail}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Truncated diagnostic response text.
        detail: String,
    },

    /// Controller rejected credentials or sent an unusable `WWW-Authenticate` header.
    #[error("DASH authentication failed: {reason}")]
    Unauthorized {
        /// Safe summary of the auth failure (never contains credentials).
        reason: String,
    },

    /// Failed to parse an HTTP Digest challenge.
    #[error("invalid HTTP Digest challenge: {0}")]
    DigestChallenge(String),

    /// Failed to parse a WS-Man XML response.
    #[error("XML parse error: {0}")]
    Xml(String),

    /// Controller returned a SOAP Fault envelope.
    #[error("WS-Man SOAP fault ({code}): {reason}")]
    SoapFault {
        /// SOAP fault code/subcode.
        code: String,
        /// SOAP fault reason text.
        reason: String,
    },

    /// Expected CIM class returned zero instances.
    #[error("DASH controller returned no instances for {resource}")]
    MissingResource {
        /// CIM class name.
        resource: &'static str,
    },

    /// Enumeration exceeded the safety bound on `Pull` calls.
    #[error("WS-Man Pull pagination exceeded limit of {limit} calls for {resource}")]
    PullLimitExceeded {
        /// CIM class name.
        resource: String,
        /// Maximum pull calls allowed.
        limit: usize,
    },

    /// `RequestPowerStateChange` returned a non-success CIM `ReturnValue`.
    #[error("RequestPowerStateChange rejected by controller with CIM ReturnValue={return_value}")]
    PowerChangeRejected {
        /// Non-zero, non-4096 CIM `ReturnValue`.
        return_value: u32,
    },

    /// Response exceeded the maximum allowed size.
    #[error("WS-Man response exceeded maximum size of {limit} bytes")]
    ResponseTooLarge {
        /// Byte limit enforced by the client.
        limit: usize,
    },
}

impl From<reqwest::Error> for DashError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(Box::new(err))
    }
}
