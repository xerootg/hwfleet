//! BIOS setup varstore maps: named settings keyed by DMI product, BIOS
//! version, and store GUID, with per-setting `verified_on` semantics.
//!
//! The firewall rules this crate enforces by construction:
//!
//! - A setting not verified on the running BIOS decodes as unmapped bytes,
//!   never as a named value.
//! - A missing or size-mismatched store is unreadable, never clean.
//! - Ignore-listed bytes carry a reason and never overlap named settings.
//!
//! Pure domain logic, no I/O: map data is parsed into these types by
//! `hwfleet-formats` (YAML/JSON) or built directly by tests.

#![forbid(unsafe_code)]

mod decode;
mod diff;
mod error;
mod map;

pub use decode::{DecodedStore, NamedSetting, StoreDecoder};
pub use diff::{covered_offsets, differing_offsets, unmapped_differences};
pub use error::BiosMapError;
pub use map::{BiosSettingsMap, IgnoreRule, SettingOption, SettingSize, SettingSpec, StoreSpec};
