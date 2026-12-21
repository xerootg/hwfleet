//! Crate-level errors for map construction.

/// A map failed validation.
#[derive(Debug, thiserror::Error)]
pub enum BiosMapError {
    #[error("setting {setting}: store {store} is not in this map")]
    UnknownStore { setting: String, store: String },
    #[error(
        "setting {setting}: offset {offset:#x}+{size} exceeds store {store} of {store_size} bytes"
    )]
    OffsetOutsideStore {
        setting: String,
        store: String,
        offset: u16,
        size: u8,
        store_size: u32,
    },
    #[error(
        "setting {setting}: verified_on is empty; a setting no one cross-checked can never be named"
    )]
    EmptyVerifiedOn { setting: String },
    #[error("setting {setting}: duplicate name")]
    DuplicateSetting { setting: String },
    #[error("store {store} offset {offset:#x}: ignore rule overlaps a named setting")]
    IgnoreOverlapsSetting { store: String, offset: u16 },
    #[error("ignore rule on store {store} at offset {offset:#x}: store is not in this map")]
    UnknownIgnoreStore { store: String, offset: u16 },
}
