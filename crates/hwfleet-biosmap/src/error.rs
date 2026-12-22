//! Crate-level errors for map construction and decoding.

/// A map or decode call failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BiosMapError {
    #[error("setting {setting}: store {store} is not in this map")]
    UnknownStore { setting: String, store: String },
    #[error("cannot diff store {store}: it is not in this map")]
    UnknownDiffStore { store: String },
    #[error(
        "store {store}: {size} bytes exceeds the {max} byte varstore width this model supports"
    )]
    StoreTooLarge { store: String, size: u32, max: u32 },
    #[error("store {store}: duplicate store name")]
    DuplicateStore { store: String },
    #[error("GUID {guid}: already used by another store in this map")]
    DuplicateStoreGuid { guid: String },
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
    #[error(
        "ignore rule on store {store} at offset {offset:#x}+{size} exceeds the store of {store_size} bytes"
    )]
    IgnoreOutsideStore {
        store: String,
        offset: u16,
        size: u8,
        store_size: u32,
    },
    #[error(
        "ignore rule on store {store} at offset {offset:#x}: every ignored byte needs a recorded reason"
    )]
    IgnoreEmptyReason { store: String, offset: u16 },
    #[error("this map targets product {map_product}, not {product}")]
    MapProductMismatch {
        map_product: String,
        product: String,
    },
    #[error("this map targets BIOS {map_version}, not the running {running}")]
    MapVersionMismatch {
        map_version: String,
        running: String,
    },
    #[error("store {store}: payload is {actual} bytes, the map expects {expected}")]
    PayloadSizeMismatch {
        store: String,
        expected: u32,
        actual: usize,
    },
}
