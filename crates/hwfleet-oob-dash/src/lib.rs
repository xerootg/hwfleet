//! Standard DMTF DASH over WS-Management client (`HTTP 623` / `HTTPS 664`).
//!
//! Speaks standard DMTF WS-Management (`DSP0226` / `DSP0227` / `DSP1027`) with HTTP Digest
//! authentication over a minimal HTTP/1.1 transport tuned for embedded controllers. Power-changing operations require a [`hwfleet_oob_core::PowerPermit`]
//! issued by [`hwfleet_oob_core::SafetyGuard`].

#![forbid(unsafe_code)]

mod client;
pub mod digest;
mod error;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
mod transport;
pub mod xml;

pub use client::{DashClient, DashCredentials, DashEndpoint};
pub use error::DashError;
