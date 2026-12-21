//! Machine identity: what profiles match on. Serial numbers are never
//! modelled.

use crate::error::{Bounded, ModelError, is_visible_ascii};
use crate::name::Name;

/// DMI vendor string (`/sys/class/dmi/id/sys_vendor`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DmiVendor(Name);

impl DmiVendor {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        if value.trim().is_empty() || !is_visible_ascii(value.trim()) {
            return Err(ModelError::new(
                "DMI vendor",
                Bounded(value),
                "not printable ASCII",
            ));
        }
        Ok(Self(Name::try_new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// DMI product name (`/sys/class/dmi/id/product_name`). Profile discovery
/// matches on this; UGREEN and GMKtec boards must additionally check the
/// vendor (their product strings are not unique per model family).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DmiProduct(Name);

impl DmiProduct {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        if value.trim().is_empty() || !is_visible_ascii(value.trim()) {
            return Err(ModelError::new(
                "DMI product",
                Bounded(value),
                "not printable ASCII",
            ));
        }
        Ok(Self(Name::try_new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// `/etc/machine-id`: 32 hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachineId(String);

impl MachineId {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let lower = value.trim().to_ascii_lowercase();
        if lower.len() == 32 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(lower))
        } else {
            Err(ModelError::new(
                "machine-id",
                Bounded(value),
                "not 32 hex chars",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A 48-bit MAC address, stored binary, displayed colon-separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Accepts `aa:bb:cc:dd:ee:ff` and `aa-bb-cc-dd-ee-ff` spellings.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        let reject = |reason| ModelError::new("MAC address", Bounded(value), reason);
        let normalized = value.trim().to_ascii_lowercase().replace(':', "-");
        let parts: Vec<&str> = normalized.split('-').collect();
        if parts.len() != 6 {
            return Err(reject("not six octets"));
        }
        let mut octets = [0u8; 6];
        for (slot, part) in parts.iter().enumerate() {
            octets[slot] = u8::from_str_radix(part, 16).map_err(|_| reject("invalid hex octet"))?;
        }
        Ok(Self(octets))
    }

    pub fn as_octets(&self) -> [u8; 6] {
        self.0
    }
}

impl std::fmt::Display for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// Who a machine is, as far as the fleet model is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineIdentity {
    pub vendor: DmiVendor,
    pub product: DmiProduct,
    pub machine_id: MachineId,
    pub macs: Vec<MacAddress>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ModelError;

    #[test]
    fn machine_id_normalizes_case() -> Result<(), ModelError> {
        let id = MachineId::try_new("0123ABCD0123ABCD0123ABCD0123ABCD")?;
        assert_eq!(id.as_str(), "0123abcd0123abcd0123abcd0123abcd");
        assert!(MachineId::try_new("short").is_err());
        Ok(())
    }

    #[test]
    fn mac_accepts_both_spellings() -> Result<(), ModelError> {
        let colon = MacAddress::parse("aa:bb:cc:dd:ee:ff")?;
        let dash = MacAddress::parse("AA-BB-CC-DD-EE-FF")?;
        assert_eq!(colon, dash);
        assert_eq!(colon.to_string(), "aa:bb:cc:dd:ee:ff");
        assert!(MacAddress::parse("aa:bb:cc").is_err());
        Ok(())
    }

    #[test]
    fn dmi_strings_reject_empty() {
        assert!(DmiVendor::try_new("  ").is_err());
        assert!(DmiProduct::try_new("NUC15CRKU5").is_ok());
    }
}
