//! UEFI GUID with canonical hyphenated text form and mixed-endian byte form.

use std::fmt;

use crate::error::{Bounded, ModelError};

/// A UEFI GUID such as `ec87d643-eba4-4bb5-a1e5-3f3e36b20da9`.
///
/// efivarfs file names and the BIOS maps both use the canonical lowercase
/// hyphenated form; the first three fields are little-endian when the GUID is
/// carried as raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// Parses the canonical `8-4-4-4-12` lowercase or uppercase hex form.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        let reject = |reason| ModelError::new("GUID", Bounded(value), reason);
        let parts: Vec<&str> = value.split('-').collect();
        let widths = [8, 4, 4, 4, 12];
        if parts.len() != 5 || parts.iter().zip(widths).any(|(p, w)| p.len() != w) {
            return Err(reject("not in 8-4-4-4-12 hex form"));
        }
        let mut bytes = [0u8; 16];
        let mut offset = 0;
        for (index, part) in parts.iter().enumerate() {
            if !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(reject("invalid hex"));
            }
            let raw = u128::from_str_radix(part, 16).map_err(|_| reject("invalid hex"))?;
            let part_bytes = part.len() / 2;
            let be = raw.to_be_bytes();
            bytes[offset..offset + part_bytes].copy_from_slice(&be[16 - part_bytes..]);
            // The first three fields are little-endian in the binary layout.
            if index < 3 {
                bytes[offset..offset + part_bytes].reverse();
            }
            offset += part_bytes;
        }
        Ok(Self(bytes))
    }

    /// Builds from the 16-byte efivarfs binary layout (mixed-endian).
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16-byte efivarfs binary layout (mixed-endian).
    pub fn as_bytes(&self) -> [u8; 16] {
        self.0
    }

    pub fn as_hyphenated(&self) -> String {
        fn field_hex(bytes: &[u8], little_endian: bool) -> String {
            let mut text: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            if little_endian {
                text.reverse();
            }
            text.join("")
        }
        let b = &self.0;
        format!(
            "{}-{}-{}-{}-{}",
            field_hex(&b[0..4], true),
            field_hex(&b[4..6], true),
            field_hex(&b[6..8], true),
            field_hex(&b[8..10], false),
            field_hex(&b[10..16], false)
        )
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_hyphenated())
    }
}

impl std::str::FromStr for Guid {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Guid::parse(value)
    }
}

#[cfg(test)]
mod tests {
    use super::Guid;
    use crate::ModelError;

    const SETUP: &str = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9";

    #[test]
    fn round_trips_text_and_bytes() -> Result<(), ModelError> {
        let guid = Guid::parse(SETUP)?;
        assert_eq!(guid.to_string(), SETUP);
        let from_bytes = Guid::from_bytes(guid.as_bytes());
        assert_eq!(from_bytes.to_string(), SETUP);
        Ok(())
    }

    #[test]
    fn mixed_endian_bytes_match_efivarfs_layout() -> Result<(), ModelError> {
        let b = Guid::parse(SETUP)?.as_bytes();
        // LE first field: 43 d6 87 ec.
        assert_eq!(&b[0..4], &[0x43, 0xd6, 0x87, 0xec]);
        // BE later fields: "a1e5" stays a1 e5.
        assert_eq!(&b[8..10], &[0xa1, 0xe5]);
        Ok(())
    }

    #[test]
    fn rejects_malformed() {
        assert!(Guid::parse("ec87d643eba44bb5a1e53f3e36b20da9").is_err());
        assert!(Guid::parse("zz87d643-eba4-4bb5-a1e5-3f3e36b20da9").is_err());
        // from_str_radix accepts signs; the digit pre-check must not.
        assert!(Guid::parse("+c87d643-eba4-4bb5-a1e5-3f3e36b20da9").is_err());
        assert!(Guid::parse("ec87d64-eba4-4bb5-a1e5-3f3e36b20da9").is_err());
    }
}
