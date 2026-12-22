//! Typed version strings. Versions are opaque text: BIOS strings, kernel
//! releases, and firmware versions do not share one ordering scheme, so
//! comparisons are textual identity, never numeric guessing.

use crate::error::{Bounded, ModelError};

fn valid_version(value: &str, kind: &'static str, allow_space: bool) -> Result<String, ModelError> {
    let trimmed = value.trim();
    let reject = |reason| ModelError::new(kind, Bounded(value), reason);
    if trimmed.is_empty() {
        return Err(reject("empty"));
    }
    if trimmed.len() > 128 {
        return Err(reject("longer than 128 chars"));
    }
    let ok = trimmed
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) || (allow_space && b == b' '));
    if !ok {
        return Err(reject("not printable"));
    }
    Ok(trimmed.to_owned())
}

macro_rules! version_newtype {
    ($name:ident, $kind:literal, $allow_space:literal, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
                Ok(Self(valid_version(value.as_ref(), $kind, $allow_space)?))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = ModelError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                $name::try_new(value)
            }
        }
    };
}

version_newtype!(
    BiosVersion,
    "BIOS version",
    true,
    "BIOS version as reported by DMI and fwupd, e.g. `CRARL579.0025.2025.0709.1422`."
);
version_newtype!(
    FirmwareVersion,
    "firmware version",
    true,
    "Firmware or component version as a vendor reports it."
);
version_newtype!(
    KernelRelease,
    "kernel release",
    false,
    "`uname -r` form kernel release, e.g. `6.8.0-155-generic`. No spaces: it names a `/lib/modules` tree."
);

impl BiosVersion {
    /// The vendor family prefix used by profile matching, e.g. `CRARL579`
    /// from `CRARL579.0025.2025.0709.1422`.
    pub fn family_prefix(&self) -> &str {
        match self.0.find('.') {
            Some(dot) => &self.0[..dot],
            None => &self.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ModelError;

    #[test]
    fn bios_version_prefix_is_up_to_first_dot() -> Result<(), ModelError> {
        let v = BiosVersion::try_new("CRARL579.0025.2025.0709.1422")?;
        assert_eq!(v.family_prefix(), "CRARL579");
        let no_dot = BiosVersion::try_new("1.09")?;
        assert_eq!(no_dot.family_prefix(), "1");
        Ok(())
    }

    #[test]
    fn kernel_release_rejects_spaces() {
        assert!(KernelRelease::try_new("6.8.0 155").is_err());
        assert!(KernelRelease::try_new("6.8.0-155-generic").is_ok());
        assert!(FirmwareVersion::try_new("v2.22.1 (2026/06/03)").is_ok());
    }
}
