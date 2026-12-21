//! Byte-level store comparison. Reference stores come from the baseline; the
//! drift engine maps differing offsets to named settings where possible and
//! reports everything else as unmapped difference bytes.

use hwfleet_model::{BiosVersion, Name};

use crate::map::BiosSettingsMap;

/// Offsets where two payloads differ, compared over the shared prefix length.
/// Extra bytes past the shorter payload are reported individually.
pub fn differing_offsets(reference: &[u8], current: &[u8]) -> Vec<u16> {
    let mut differing = Vec::new();
    for (index, (a, b)) in reference.iter().zip(current).enumerate() {
        if a != b {
            differing.push(index as u16);
        }
    }
    let shared = reference.len().min(current.len());
    for index in shared..reference.len().max(current.len()) {
        differing.push(index as u16);
    }
    differing
}

/// Offsets covered by settings verified on `running`, plus ignore rules.
/// Unverified settings cover nothing: their bytes are unmapped until they
/// have been cross-checked on the running BIOS.
pub fn covered_offsets(map: &BiosSettingsMap, store: &Name, running: &BiosVersion) -> Vec<u16> {
    let decoder = crate::decode::StoreDecoder::new(map, running);
    let mut covered = Vec::new();
    for (index, setting) in map.settings.iter().enumerate() {
        if &setting.store != store || !decoder.is_verified(index) {
            continue;
        }
        for byte in 0..u16::from(setting.size.byte_len()) {
            covered.push(setting.offset + byte);
        }
    }
    for rule in &map.ignore {
        if &rule.store != store {
            continue;
        }
        for byte in 0..u16::from(rule.size) {
            covered.push(rule.offset + byte);
        }
    }
    covered
}

/// Differences between two payloads at offsets the map does not name on the
/// running BIOS. These are the bytes drift reports as unmapped differences;
/// named settings are compared by value, ignore-listed bytes never report.
pub fn unmapped_differences(
    map: &BiosSettingsMap,
    store: &Name,
    running: &BiosVersion,
    reference: &[u8],
    current: &[u8],
) -> Vec<u16> {
    let covered = covered_offsets(map, store, running);
    differing_offsets(reference, current)
        .into_iter()
        .filter(|offset| !covered.contains(offset))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::StoreDecoder;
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
                    meaning: Name::try_new("Enabled")?,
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
            setting("named-ok", 1, true)?,
            setting("named-future", 5, false)?,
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
        let reference = [0u8; 8];
        let mut current = [0u8; 8];
        current[1] = 1; // named-ok: named difference
        current[3] = 9; // unmapped difference
        current[5] = 1; // named-future: unverified on 0025 -> unmapped difference
        current[7] = 4; // ignore rule: never reports
        let diffs = unmapped_differences(&map, &store, &running, &reference, &current);
        assert_eq!(diffs, vec![3, 5]);
        let _ = StoreDecoder::new(&map, &running);
        Ok(())
    }

    #[test]
    fn length_mismatch_reports_tail_offsets() {
        let diffs = differing_offsets(&[1, 2, 3, 4], &[1, 2]);
        assert_eq!(diffs, vec![2, 3]);
        assert!(differing_offsets(&[1, 2], &[1, 2]).is_empty());
    }
}
