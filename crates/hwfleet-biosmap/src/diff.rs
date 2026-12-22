//! Byte-level store comparison. Reference stores come from the baseline; the
//! drift engine maps differing offsets to named settings where possible and
//! reports everything else as unmapped difference bytes.
//!
//! All offset arithmetic is `u32`; store widths are bounded at construction,
//! so no wrap can hide a difference in release builds.

use hwfleet_model::{BiosVersion, DmiProduct, Name};

use crate::error::BiosMapError;
use crate::map::BiosSettingsMap;

/// Offsets where two payloads differ, compared over the shared prefix length.
/// Extra bytes past the shorter payload are reported individually.
pub fn differing_offsets(reference: &[u8], current: &[u8]) -> Vec<u32> {
    let mut differing = Vec::new();
    for (index, (a, b)) in reference.iter().zip(current).enumerate() {
        if a != b {
            differing.push(index as u32);
        }
    }
    let shared = reference.len().min(current.len());
    for index in shared..reference.len().max(current.len()) {
        differing.push(index as u32);
    }
    differing
}

/// Offsets covered by settings verified on `running`, plus ignore rules.
/// Unverified settings cover nothing: their bytes are unmapped until they
/// have been cross-checked on the running BIOS. Errors when the map does
/// not target this product or BIOS: an empty set would silently drop
/// every difference.
pub fn covered_offsets(
    map: &BiosSettingsMap,
    product: &DmiProduct,
    store: &Name,
    running: &BiosVersion,
) -> Result<Vec<u32>, BiosMapError> {
    let decoder = map.decoder(product, running)?;
    let mut covered = Vec::new();
    for setting in map
        .settings()
        .iter()
        .filter(|setting| &setting.store == store && decoder.is_verified(setting))
    {
        for byte in 0..u32::from(setting.size.byte_len()) {
            covered.push(u32::from(setting.offset) + byte);
        }
    }
    for rule in map.ignore().iter().filter(|rule| &rule.store == store) {
        for byte in 0..u32::from(rule.size) {
            covered.push(u32::from(rule.offset) + byte);
        }
    }
    Ok(covered)
}

/// Differences between two payloads at offsets the map does not name on the
/// running BIOS. These are the bytes drift reports as unmapped differences;
/// named settings are compared by value, ignore-listed bytes never report.
/// Both payloads must match the mapped store size: a wrong-size payload is
/// an unreadable store, not a wall of differences.
pub fn unmapped_differences(
    map: &BiosSettingsMap,
    product: &DmiProduct,
    store: &Name,
    running: &BiosVersion,
    reference: &[u8],
    current: &[u8],
) -> Result<Vec<u32>, BiosMapError> {
    let Some(spec) = map.store(store) else {
        return Err(BiosMapError::UnknownDiffStore {
            store: store.to_string(),
        });
    };
    let expected = spec.size;
    let wrong =
        |actual: &[_]| u64::try_from(actual.len()).unwrap_or(u64::MAX) != u64::from(expected);
    if wrong(reference) || wrong(current) {
        return Err(BiosMapError::PayloadSizeMismatch {
            store: store.to_string(),
            expected,
            actual: reference.len().max(current.len()),
        });
    }
    let covered = covered_offsets(map, product, store, running)?;
    Ok(differing_offsets(reference, current)
        .into_iter()
        .filter(|offset| !covered.contains(offset))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::{SettingOption, SettingSize, SettingSpec, StoreSpec};
    use hwfleet_model::{BiosVersion, DmiProduct};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn map() -> TestResult<BiosSettingsMap> {
        let store = Name::try_new("Setup")?;
        let running = BiosVersion::try_new("0025")?;
        let spec = StoreSpec {
            name: store.clone(),
            guid: "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?,
            size: 8,
        };
        let setting = |name: &str, offset: u16, verified: bool| -> TestResult<SettingSpec> {
            Ok(SettingSpec {
                name: Name::try_new(name)?,
                store: store.clone(),
                offset,
                size: SettingSize::Byte,
                options: vec![SettingOption {
                    value: 1,
                    meaning: hwfleet_model::Label::try_new("Enabled")?,
                }],
                default: None,
                verified_on: vec![if verified {
                    BiosVersion::try_new("0025")?
                } else {
                    BiosVersion::try_new("0033")?
                }],
                volatile: false,
                hidden: false,
                denied: false,
            })
        };
        let settings = vec![
            setting("cross-checked", 1, true)?,
            setting("only-0033", 5, false)?,
        ];
        let ignore = vec![crate::map::IgnoreRule {
            store: store.clone(),
            offset: 7,
            size: 1,
            reason: "volatile counter".to_owned(),
        }];
        Ok(BiosSettingsMap::try_new(
            DmiProduct::try_new("node-a")?,
            running,
            vec![spec],
            settings,
            ignore,
        )?)
    }

    #[test]
    fn unmapped_differences_skip_named_and_ignored_bytes() -> TestResult<()> {
        let map = map()?;
        let store = Name::try_new("Setup")?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let reference = [0u8; 8];
        let mut current = [0u8; 8];
        current[1] = 1; // cross-checked: named difference
        current[3] = 9; // unmapped difference
        current[5] = 1; // only-0033: unverified on 0025 -> unmapped difference
        current[7] = 4; // ignore rule: never reports
        let diffs = unmapped_differences(&map, &product, &store, &running, &reference, &current)?;
        assert_eq!(diffs, vec![3, 5]);
        Ok(())
    }

    #[test]
    fn length_mismatch_reports_tail_offsets() {
        let diffs = differing_offsets(&[1, 2, 3, 4], &[1, 2]);
        assert_eq!(diffs, vec![2, 3]);
        assert!(differing_offsets(&[1, 2], &[1, 2]).is_empty());
    }

    #[test]
    fn wrong_size_payload_is_an_error_not_differences() -> TestResult<()> {
        let map = map()?;
        let store = Name::try_new("Setup")?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let error =
            match unmapped_differences(&map, &product, &store, &running, &[0u8; 8], &[0u8; 16]) {
                Ok(_) => return Err("size mismatch must be refused".into()),
                Err(error) => error,
            };
        assert!(matches!(error, BiosMapError::PayloadSizeMismatch { .. }));
        Ok(())
    }

    #[test]
    fn byte_zero_difference_survives_at_the_width_limit() -> TestResult<()> {
        // A store at the maximum width with a Word setting ending exactly at
        // the top: the old u16 math wrapped here and hid a difference at
        // byte 0 in release builds.
        let store = Name::try_new("Big")?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let spec = StoreSpec {
            name: store.clone(),
            guid: "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?,
            size: crate::map::MAX_STORE_SIZE,
        };
        let setting = SettingSpec {
            name: Name::try_new("top-word")?,
            store: store.clone(),
            offset: u16::MAX - 1, // 65534: the last Word fits a 65536-byte store
            size: SettingSize::Word,
            options: Vec::new(),
            default: None,
            verified_on: vec![BiosVersion::try_new("0025")?],
            volatile: false,
            hidden: false,
            denied: false,
        };
        let map = BiosSettingsMap::try_new(
            DmiProduct::try_new("node-a")?,
            running.clone(),
            vec![spec],
            vec![setting],
            Vec::new(),
        )?;
        let reference = vec![0u8; crate::map::MAX_STORE_SIZE as usize];
        let mut current = vec![0u8; crate::map::MAX_STORE_SIZE as usize];
        current[0] = 9;
        let diffs = unmapped_differences(&map, &product, &store, &running, &reference, &current)?;
        assert_eq!(diffs, vec![0]);
        Ok(())
    }
}
