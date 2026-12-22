//! Machine identity: what profiles match on. Serial numbers are never
//! modelled.

use std::fmt;
use std::str::FromStr;

use crate::error::{Bounded, ModelError};
use crate::name::Label;

/// DMI vendor string (`/sys/class/dmi/id/sys_vendor`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DmiVendor(Label);

impl DmiVendor {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        Ok(Self(Label::try_new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for DmiVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl FromStr for DmiVendor {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        DmiVendor::try_new(value)
    }
}

/// DMI product name (`/sys/class/dmi/id/product_name`). Profile discovery
/// matches on this. Some vendors ship one product string across model
/// families, so discovery may additionally match on the vendor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DmiProduct(Label);

impl DmiProduct {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        Ok(Self(Label::try_new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for DmiProduct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl FromStr for DmiProduct {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        DmiProduct::try_new(value)
    }
}

/// `/etc/machine-id`: 32 hexadecimal characters. The all-zero sentinel is
/// rejected: it is what systemd writes for an unprovisioned image, and every
/// such image would otherwise share one identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachineId(String);

impl MachineId {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let lower = value.trim().to_ascii_lowercase();
        let reject = |reason| ModelError::new("machine-id", Bounded(value), reason);
        if lower.len() != 32 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(reject("not 32 hex chars"));
        }
        if lower.bytes().all(|b| b == b'0') {
            return Err(reject("uninitialized sentinel (all zeros)"));
        }
        Ok(Self(lower))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MachineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for MachineId {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        MachineId::try_new(value)
    }
}

/// A 48-bit MAC address, stored binary, displayed colon-separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Accepts `aa:bb:cc:dd:ee:ff` and `aa-bb-cc-dd-ee-ff` spellings. Every
    /// octet must be exactly two hex digits; signs and single digits are
    /// rejected.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        let reject = |reason| ModelError::new("MAC address", Bounded(value), reason);
        let normalized = value.trim().to_ascii_lowercase().replace(':', "-");
        let parts: Vec<&str> = normalized.split('-').collect();
        if parts.len() != 6 {
            return Err(reject("not six octets"));
        }
        let mut octets = [0u8; 6];
        for (slot, part) in parts.iter().enumerate() {
            let valid = part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid {
                return Err(reject("octets must be two hex digits"));
            }
            octets[slot] = u8::from_str_radix(part, 16).map_err(|_| reject("invalid hex octet"))?;
        }
        Ok(Self(octets))
    }

    pub fn as_octets(&self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl FromStr for MacAddress {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        MacAddress::parse(value)
    }
}

/// Who a machine is, as far as the fleet model is concerned. The MAC set is
/// stored sorted and deduplicated; build through [`MachineIdentity::try_new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineIdentity {
    vendor: DmiVendor,
    product: DmiProduct,
    machine_id: MachineId,
    macs: Vec<MacAddress>,
}

impl MachineIdentity {
    /// Validates and normalizes the identity: the MAC set becomes sorted and
    /// deduplicated so comparisons between machines are meaningful.
    pub fn try_new(
        vendor: DmiVendor,
        product: DmiProduct,
        machine_id: MachineId,
        macs: Vec<MacAddress>,
    ) -> Result<Self, ModelError> {
        let mut macs = macs;
        macs.sort();
        macs.dedup();
        Ok(Self {
            vendor,
            product,
            machine_id,
            macs,
        })
    }

    pub fn vendor(&self) -> &DmiVendor {
        &self.vendor
    }

    pub fn product(&self) -> &DmiProduct {
        &self.product
    }

    pub fn machine_id(&self) -> &MachineId {
        &self.machine_id
    }

    /// Sorted, deduplicated MAC set.
    pub fn macs(&self) -> &[MacAddress] {
        &self.macs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ModelError;

    #[test]
    fn machine_id_normalizes_case_and_rejects_sentinel() -> Result<(), ModelError> {
        let id = MachineId::try_new("0123ABCD0123ABCD0123ABCD0123ABCD")?;
        assert_eq!(id.as_str(), "0123abcd0123abcd0123abcd0123abcd");
        assert_eq!(id.to_string(), "0123abcd0123abcd0123abcd0123abcd");
        assert!(MachineId::try_new("short").is_err());
        assert!(MachineId::try_new("00000000000000000000000000000000").is_err());
        Ok(())
    }

    #[test]
    fn mac_accepts_both_spellings_and_rejects_signs() -> Result<(), ModelError> {
        let colon = MacAddress::parse("aa:bb:cc:dd:ee:ff")?;
        let dash = MacAddress::parse("AA-BB-CC-DD-EE-FF")?;
        assert_eq!(colon, dash);
        assert_eq!(colon.to_string(), "aa:bb:cc:dd:ee:ff");
        assert!(MacAddress::parse("aa:bb:cc").is_err());
        assert!(MacAddress::parse("aa:+1:cc:dd:ee:ff").is_err());
        assert!(MacAddress::parse("a:bb:cc:dd:ee:ff").is_err());
        Ok(())
    }

    #[test]
    fn dmi_strings_take_firmware_shaped_text() -> Result<(), ModelError> {
        let vendor = DmiVendor::try_new("American Megatrends International, LLC.")?;
        assert_eq!(vendor.as_str(), "American Megatrends International, LLC.");
        DmiProduct::try_new("To Be Filled By O.E.M.")?;
        assert!(DmiVendor::try_new("  ").is_err());
        Ok(())
    }

    #[test]
    fn identity_normalizes_the_mac_set() -> Result<(), ModelError> {
        let identity = MachineIdentity::try_new(
            DmiVendor::try_new("ACME")?,
            DmiProduct::try_new("node-a")?,
            MachineId::try_new("0123abcd0123abcd0123abcd0123abcd")?,
            vec![
                MacAddress::parse("cc:dd:ee:ff:00:11")?,
                MacAddress::parse("aa:bb:cc:dd:ee:ff")?,
                MacAddress::parse("cc:dd:ee:ff:00:11")?,
            ],
        )?;
        let macs = identity.macs();
        assert_eq!(macs.len(), 2);
        assert_eq!(macs[0], MacAddress::parse("aa:bb:cc:dd:ee:ff")?);
        Ok(())
    }
}
