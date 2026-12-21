//! Off-cluster out-of-band management service for `hwfleet`.
//!
//! Serves an authenticated MCP endpoint (`POST /mcp`), a Prometheus exposition
//! (`GET /metrics`), and a break-glass CLI. Configuration is parsed once into
//! validated runtime types ([`OobConfig`]) and every power-changing action flows
//! through the [`hwfleet_oob_core::SafetyGuard`] double opt-in gate.

#![forbid(unsafe_code)]

mod config;
mod error;
mod mcp;
mod poller;
mod service;

pub mod metrics;

pub use config::OobConfig;
pub use error::ServiceError;
pub use mcp::{
    McpState, identify_to_json, inventory_to_json, mcp_router, power_status_to_json,
    receipt_to_json,
};
pub use metrics::Metrics;
pub use poller::run_poller;
pub use service::OobService;
