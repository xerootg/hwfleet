//! The out-of-band service layer: one client per validated target, all power
//! changes gated by [`hwfleet_oob_core::SafetyGuard`].

use std::collections::HashMap;

use hwfleet_oob_core::{
    HardwareInventory, IdentifyInfo, PowerAction, PowerChangeReceipt, PowerPolicy, PowerStatus,
    TargetName,
};

use crate::config::OobConfig;
use crate::error::ServiceError;

/// Per-target client bundle.
#[derive(Debug)]
struct TargetHandle {
    policy: PowerPolicy,
    client: hwfleet_oob_dash::DashClient,
}

impl TargetHandle {
    fn endpoint_url(&self) -> String {
        self.client.endpoint().url().to_string()
    }
}

/// Registry of validated targets with live controller clients.
#[derive(Debug)]
pub struct OobService {
    targets: HashMap<TargetName, TargetHandle>,
}

impl OobService {
    /// Builds the service from validated configuration.
    pub fn from_config(config: &OobConfig) -> Result<Self, ServiceError> {
        let mut targets = HashMap::new();
        for t in &config.targets {
            let client =
                hwfleet_oob_dash::DashClient::new(t.endpoint.clone(), t.credentials.clone())
                    .map_err(ServiceError::from)?;
            targets.insert(
                t.name.clone(),
                TargetHandle {
                    policy: t.policy,
                    client,
                },
            );
        }
        Ok(Self { targets })
    }

    /// Returns the configured target names in configuration order.
    #[must_use]
    pub fn target_names(&self) -> Vec<TargetName> {
        let mut names: Vec<TargetName> = self.targets.keys().cloned().collect();
        names.sort();
        names
    }

    /// Returns the endpoint URL for `target`.
    #[must_use]
    pub fn endpoint_url(&self, target: &TargetName) -> Option<String> {
        self.targets.get(target).map(TargetHandle::endpoint_url)
    }

    /// Returns the per-target power-control policy.
    #[must_use]
    pub fn policy(&self, target: &TargetName) -> Option<PowerPolicy> {
        self.targets.get(target).map(|h| h.policy)
    }

    /// Calls WS-Management `Identify` on `target`.
    pub async fn identify(&self, target: &TargetName) -> Result<IdentifyInfo, ServiceError> {
        let handle = self.handle(target)?;
        Ok(handle.client.identify().await?)
    }

    /// Reads the power status of `target`.
    pub async fn power_status(&self, target: &TargetName) -> Result<PowerStatus, ServiceError> {
        let handle = self.handle(target)?;
        Ok(handle.client.power_status().await?)
    }

    /// Reads hardware inventory from `target`.
    pub async fn inventory(&self, target: &TargetName) -> Result<HardwareInventory, ServiceError> {
        let handle = self.handle(target)?;
        Ok(handle.client.hardware_inventory().await?)
    }

    /// Requests a power state change on `target`.
    ///
    /// The double opt-in gate ([`hwfleet_oob_core::SafetyGuard`]) runs here so no
    /// caller can bypass either the per-target policy or the explicit confirmation.
    pub async fn power_change(
        &self,
        target: &TargetName,
        action: PowerAction,
        confirm: bool,
        caller: &str,
    ) -> Result<PowerChangeReceipt, ServiceError> {
        let handle = self.handle(target)?;
        let permit = hwfleet_oob_core::SafetyGuard::authorize(
            handle.policy,
            hwfleet_oob_core::PowerRequest {
                target: target.clone(),
                action,
                confirm,
                caller: caller.to_owned(),
            },
        )
        .map_err(ServiceError::from)?;
        Ok(handle.client.request_power_state_change(&permit).await?)
    }

    fn handle(&self, target: &TargetName) -> Result<&TargetHandle, ServiceError> {
        self.targets
            .get(target)
            .ok_or_else(|| ServiceError::TargetUnknown(target.clone()))
    }
}
