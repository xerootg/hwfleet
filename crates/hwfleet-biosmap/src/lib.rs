//! BIOS setup varstore maps: named settings keyed by DMI product, BIOS
//! version, and store GUID, with per-setting `verified_on` semantics.
//!
//! The rules this crate enforces by construction:
//!
//! - A setting not verified on the running BIOS decodes as unmapped bytes,
//!   never as a named value.
//! - A missing store, a size mismatch, and an unmapped store name are three
//!   distinct unreadable reasons; none of them reads as clean.
//! - Ignore-listed bytes carry a reason and never overlap named settings.
//! - Store widths are bounded and every offset calculation is `u32`, so a
//!   wrap cannot hide a difference in release builds.
//! - A decoder only exists for the BIOS version the map targets.
//!
//! Pure domain logic, no I/O: map data is parsed into these types by
//! `hwfleet-formats` (YAML/JSON) or built directly by tests.

#![forbid(unsafe_code)]

mod decode;
mod diff;
mod error;
mod map;

pub use decode::{DecodedStore, NamedSetting, StoreDecoder, StoreRead, StoreUnreadable};
pub use diff::{covered_offsets, differing_offsets, unmapped_differences};
pub use error::BiosMapError;
pub use map::{
    BiosSettingsMap, IgnoreRule, MAX_STORE_SIZE, SettingOption, SettingSize, SettingSpec, StoreSpec,
};
