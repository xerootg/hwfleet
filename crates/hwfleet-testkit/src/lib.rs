//! Synthetic host trees for hwfleet tests.
//!
//! [`FakeHost`] builds a tempdir laid out like the agent's mount points
//! (`sys/`, `proc/`, `etc/`, `var/`, `boot/`) and fills it with placeholder
//! content. Tests construct one, write the facts they exercise, and hand the
//! paths to collectors with injectable roots. Everything in here uses
//! synthetic names; no captured site data belongs in this crate.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hwfleet_model::Guid;

/// A disposable fake host filesystem.
#[derive(Debug)]
pub struct FakeHost {
    root: tempfile::TempDir,
}

impl FakeHost {
    /// Creates the root and the standard subtree layout.
    pub fn new() -> io::Result<Self> {
        let root = tempfile::tempdir()?;
        for dir in ["sys", "proc", "etc", "var", "boot", "usr/lib/modules"] {
            fs::create_dir_all(root.path().join(dir))?;
        }
        Ok(Self { root })
    }

    /// The fake host root. All other accessors hang off it.
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    pub fn sys(&self) -> PathBuf {
        self.root.path().join("sys")
    }

    pub fn proc(&self) -> PathBuf {
        self.root.path().join("proc")
    }

    pub fn etc(&self) -> PathBuf {
        self.root.path().join("etc")
    }

    pub fn var(&self) -> PathBuf {
        self.root.path().join("var")
    }

    pub fn modules_root(&self) -> PathBuf {
        self.root.path().join("usr/lib/modules")
    }

    /// The efivarfs mount point under the fake `/sys`.
    pub fn efivars(&self) -> PathBuf {
        self.sys().join("firmware/efi/efivars")
    }

    /// Writes a file relative to the fake host root, creating parents.
    pub fn write(&self, relative: &str, content: &[u8]) -> io::Result<()> {
        let path = self.root.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)
    }

    /// Writes one efivarfs variable with its attribute header.
    pub fn write_efivar(
        &self,
        name: &str,
        guid: &Guid,
        attributes: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        fs::create_dir_all(self.efivars())?;
        let mut raw = Vec::with_capacity(payload.len() + 4);
        raw.extend_from_slice(&attributes.to_le_bytes());
        raw.extend_from_slice(payload);
        self.write(&format!("sys/firmware/efi/efivars/{name}-{guid}"), &raw)
    }

    /// Writes the DMI identity files the collectors read.
    pub fn write_dmi(
        &self,
        vendor: &str,
        product: &str,
        bios_version: &str,
        bios_release: &str,
    ) -> io::Result<()> {
        let dmi = self.sys().join("class/dmi/id");
        fs::create_dir_all(&dmi)?;
        for (file, value) in [
            ("sys_vendor", vendor),
            ("product_name", product),
            ("bios_version", bios_version),
            ("bios_release", bios_release),
        ] {
            fs::write(dmi.join(file), format!("{value}\n"))?;
        }
        Ok(())
    }

    /// Creates a module tree for one kernel release.
    pub fn install_module_tree(&self, release: &str) -> io::Result<()> {
        fs::create_dir_all(self.modules_root().join(release))?;
        fs::write(
            self.modules_root().join(release).join("modules.dep"),
            "kernel/drivers/base/core.ko:\n",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn writes_efivars_with_attribute_headers() -> TestResult {
        let host = FakeHost::new()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        host.write_efivar("Setup", &guid, 7, &[1, 2, 3])?;
        let raw = fs::read(host.efivars().join(format!("Setup-{guid}")))?;
        assert_eq!(raw, [7u8, 0, 0, 0, 1, 2, 3]);
        Ok(())
    }

    #[test]
    fn writes_dmi_identity() -> TestResult {
        let host = FakeHost::new()?;
        host.write_dmi("ACME", "node-a", "1.0025", "5.29")?;
        let vendor = fs::read_to_string(host.sys().join("class/dmi/id/sys_vendor"))?;
        assert_eq!(vendor.trim(), "ACME");
        Ok(())
    }
}
