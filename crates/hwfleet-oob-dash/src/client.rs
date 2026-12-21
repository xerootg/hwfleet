//! Async DMTF DASH WS-Management client built on `reqwest`.

use std::fmt;
use std::time::Duration;

use hwfleet_oob_core::{
    HardwareInventory, IdentifyInfo, PowerChangeReceipt, PowerPermit, PowerStatus, Secret,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use url::Url;
use uuid::Uuid;

use crate::digest::DigestChallenge;
use crate::error::DashError;
use crate::xml::{
    self, CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE, CLASS_BIOS_ELEMENT, CLASS_CHASSIS,
    CLASS_COMPUTER_SYSTEM, CLASS_FAN, CLASS_NUMERIC_SENSOR, CLASS_PHYSICAL_MEMORY,
    CLASS_POWER_MANAGEMENT_SERVICE, CLASS_PROCESSOR, CimInstance, SystemRef,
};

const SOAP_CONTENT_TYPE: &str = "application/soap+xml;charset=UTF-8";
/// Safety bound on `Pull` calls: embedded controllers commonly return one item per
/// `Pull` (Realtek does), so the bound must sit above any plausible instance count.
const MAX_PULL_ITERATIONS: usize = 512;
/// Safety bound on accumulated instances per enumeration.
const MAX_PULL_ITEMS: usize = 256;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const PULL_BATCH_SIZE: u32 = 16;

/// Validated DASH controller endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashEndpoint {
    url: Url,
    tls_insecure: bool,
    timeout: Duration,
}

impl DashEndpoint {
    /// Parses and validates an `http://` or `https://` WS-Man endpoint URL.
    pub fn parse(raw: &str, tls_insecure: bool, timeout: Duration) -> Result<Self, DashError> {
        let mut url = Url::parse(raw).map_err(|_| DashError::InvalidEndpoint {
            endpoint: raw.to_owned(),
            reason: "must be a valid http:// or https:// URL",
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(DashError::InvalidEndpoint {
                endpoint: raw.to_owned(),
                reason: "scheme must be http or https",
            });
        }
        if url.host_str().is_none() {
            return Err(DashError::InvalidEndpoint {
                endpoint: raw.to_owned(),
                reason: "URL must include a host",
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(DashError::InvalidEndpoint {
                endpoint: raw.to_owned(),
                reason: "URL must not embed credentials; pass them via the credential sources",
            });
        }
        if url.path().is_empty() || url.path() == "/" {
            url.set_path("/wsman");
        }
        if timeout.is_zero() {
            return Err(DashError::InvalidEndpoint {
                endpoint: raw.to_owned(),
                reason: "timeout must be non-zero",
            });
        }
        Ok(Self {
            url,
            tls_insecure,
            timeout,
        })
    }

    /// Returns the validated endpoint URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns whether TLS certificate verification is explicitly disabled for this target.
    #[must_use]
    pub const fn tls_insecure(&self) -> bool {
        self.tls_insecure
    }

    /// Returns the per-request timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    fn request_uri(&self) -> String {
        match self.url.query() {
            Some(q) => format!("{}?{q}", self.url.path()),
            None => self.url.path().to_owned(),
        }
    }
}

/// Redacted credentials for DASH HTTP Digest authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct DashCredentials {
    username: Secret,
    password: Secret,
}

impl DashCredentials {
    /// Constructs credentials from validated [`Secret`] values.
    #[must_use]
    pub const fn new(username: Secret, password: Secret) -> Self {
        Self { username, password }
    }
}

impl fmt::Debug for DashCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DashCredentials")
            .field("username", &self.username)
            .field("password", &self.password)
            .finish()
    }
}

/// Async client speaking standard DMTF DASH over WS-Management.
#[derive(Clone)]
pub struct DashClient {
    endpoint: DashEndpoint,
    credentials: DashCredentials,
    http: reqwest::Client,
}

impl fmt::Debug for DashClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DashClient")
            .field("endpoint", &self.endpoint)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl DashClient {
    /// Builds a [`DashClient`] with an isolated HTTP/1.1 `reqwest::Client`.
    pub fn new(endpoint: DashEndpoint, credentials: DashCredentials) -> Result<Self, DashError> {
        let http = reqwest::Client::builder()
            .http1_only()
            .no_proxy()
            .timeout(endpoint.timeout())
            .connect_timeout(endpoint.timeout().min(Duration::from_secs(10)))
            .danger_accept_invalid_certs(endpoint.tls_insecure())
            .build()?;
        Ok(Self {
            endpoint,
            credentials,
            http,
        })
    }

    /// Returns the configured endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &DashEndpoint {
        &self.endpoint
    }

    /// Calls WS-Management `Identify`.
    pub async fn identify(&self) -> Result<IdentifyInfo, DashError> {
        let body = xml::build_identify();
        let resp = self.post_wsman(&body).await?;
        xml::parse_identify(&resp)
    }

    /// Enumerates every instance of `cim_class`, looping `Pull` until `EndOfSequence`.
    pub async fn enumerate_class(&self, cim_class: &str) -> Result<Vec<CimInstance>, DashError> {
        let mid = Uuid::new_v4().to_string();
        let enum_body = xml::build_enumerate(self.endpoint.url().as_str(), cim_class, &mid);
        let enum_resp = self.post_wsman(&enum_body).await?;
        // Some controllers answer Enumerate with a one-shot WS-Enumeration response: inline
        // `<Items>` and no `<EnumerationContext>`. Parse the envelope generically so those
        // items are returned instead of an empty result.
        let first_page = xml::parse_pull_response(&enum_resp)?;
        let Some(mut context) = first_page.next_context else {
            if first_page.items.len() > MAX_PULL_ITEMS {
                return Err(DashError::PullLimitExceeded {
                    resource: cim_class.to_owned(),
                    limit: MAX_PULL_ITEMS,
                });
            }
            return Ok(first_page.items);
        };

        let mut all_items = first_page.items;
        for _ in 0..MAX_PULL_ITERATIONS {
            let pull_mid = Uuid::new_v4().to_string();
            let pull_body = xml::build_pull(
                self.endpoint.url().as_str(),
                cim_class,
                &context,
                PULL_BATCH_SIZE,
                &pull_mid,
            );
            let pull_resp = self.post_wsman(&pull_body).await?;
            let page = xml::parse_pull_response(&pull_resp)?;
            all_items.extend(page.items);
            if all_items.len() > MAX_PULL_ITEMS {
                return Err(DashError::PullLimitExceeded {
                    resource: cim_class.to_owned(),
                    limit: MAX_PULL_ITEMS,
                });
            }
            if page.end_of_sequence {
                return Ok(all_items);
            }
            match page.next_context {
                Some(next) => context = next,
                None => return Ok(all_items),
            }
        }

        Err(DashError::PullLimitExceeded {
            resource: cim_class.to_owned(),
            limit: MAX_PULL_ITERATIONS,
        })
    }

    /// Reads current and available power states from `CIM_AssociatedPowerManagementService`.
    pub async fn power_status(&self) -> Result<PowerStatus, DashError> {
        let items = self
            .enumerate_class(CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE)
            .await?;
        let first = items.first().ok_or(DashError::MissingResource {
            resource: CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE,
        })?;
        Ok(xml::instance_to_power_status(first))
    }

    /// Reads hardware inventory across standard DMTF DASH CIM classes.
    ///
    /// Optional classes that return a SOAP fault on a given controller are omitted rather than
    /// failing the entire inventory query; every other error propagates, while `Identify` must
    /// succeed.
    pub async fn hardware_inventory(&self) -> Result<HardwareInventory, DashError> {
        let identify = self.identify().await?;

        let system = self
            .enumerate_optional(CLASS_COMPUTER_SYSTEM)
            .await?
            .into_iter()
            .next()
            .map(|inst| xml::instance_to_computer_system(&inst));
        let chassis = self
            .enumerate_optional(CLASS_CHASSIS)
            .await?
            .into_iter()
            .next()
            .map(|inst| xml::instance_to_chassis(&inst));
        let bios = self
            .enumerate_optional(CLASS_BIOS_ELEMENT)
            .await?
            .into_iter()
            .next()
            .map(|inst| xml::instance_to_bios(&inst));
        let processors = self
            .enumerate_optional(CLASS_PROCESSOR)
            .await?
            .iter()
            .map(xml::instance_to_processor)
            .collect();
        let memory = self
            .enumerate_optional(CLASS_PHYSICAL_MEMORY)
            .await?
            .iter()
            .map(xml::instance_to_memory)
            .collect();
        let sensors = self
            .enumerate_optional(CLASS_NUMERIC_SENSOR)
            .await?
            .iter()
            .map(xml::instance_to_sensor)
            .collect();
        let fans = self
            .enumerate_optional(CLASS_FAN)
            .await?
            .iter()
            .map(xml::instance_to_fan)
            .collect();

        Ok(HardwareInventory {
            identify,
            system,
            chassis,
            bios,
            processors,
            memory,
            sensors,
            fans,
        })
    }

    /// Sends a DMTF `RequestPowerStateChange` authorized by a [`PowerPermit`].
    pub async fn request_power_state_change(
        &self,
        permit: &PowerPermit,
    ) -> Result<PowerChangeReceipt, DashError> {
        let services = self.enumerate_class(CLASS_POWER_MANAGEMENT_SERVICE).await?;
        let service_inst = services.first().ok_or(DashError::MissingResource {
            resource: CLASS_POWER_MANAGEMENT_SERVICE,
        })?;
        let service_ref = xml::instance_to_power_service_ref(service_inst)?;

        let systems = self.enumerate_class(CLASS_COMPUTER_SYSTEM).await?;
        let system_ref = match systems.first() {
            Some(inst) => {
                let info = xml::instance_to_computer_system(inst);
                SystemRef {
                    creation_class_name: info.creation_class_name,
                    name: if info.name.is_empty() {
                        service_ref.system_name.clone()
                    } else {
                        info.name
                    },
                }
            }
            None => SystemRef {
                creation_class_name: service_ref.system_creation_class_name.clone(),
                name: service_ref.system_name.clone(),
            },
        };

        let mid = Uuid::new_v4().to_string();
        let body = xml::build_request_power_state_change(
            self.endpoint.url().as_str(),
            &service_ref,
            &system_ref,
            permit.action(),
            &mid,
        );
        let resp = self.post_wsman(&body).await?;
        let (return_value, job_id) = xml::parse_power_change_response(&resp)?;

        // CIM ReturnValue: 0 = Completed with No Error; 4096 = Method Parameters Checked - Job Started.
        if return_value != 0 && return_value != 4096 {
            return Err(DashError::PowerChangeRejected { return_value });
        }

        Ok(PowerChangeReceipt {
            target: permit.target().clone(),
            action: permit.action(),
            return_value,
            job_id,
        })
    }

    /// Enumerates an optional inventory class: a SOAP fault yields an empty result (the
    /// controller does not implement the class), while any other error propagates.
    async fn enumerate_optional(&self, cim_class: &str) -> Result<Vec<CimInstance>, DashError> {
        match self.enumerate_class(cim_class).await {
            Ok(items) => Ok(items),
            Err(DashError::SoapFault { .. }) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    async fn post_wsman(&self, soap_body: &str) -> Result<String, DashError> {
        let initial = self
            .http
            .post(self.endpoint.url().clone())
            .header(CONTENT_TYPE, SOAP_CONTENT_TYPE)
            .body(soap_body.to_owned())
            .send()
            .await?;

        let response = if initial.status() == reqwest::StatusCode::UNAUTHORIZED {
            // Extract all WWW-Authenticate headers and drop the 401 response immediately without
            // awaiting its body: embedded DASH TLS stacks commonly close TCP on 401 without a
            // TLS close_notify alert, which would otherwise trigger an UnexpectedEof read error.
            let challenges: Vec<String> = initial
                .headers()
                .get_all(WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                .collect();
            drop(initial);

            let challenge = DigestChallenge::parse_headers(challenges.iter().map(String::as_str))?;
            let cnonce = Uuid::new_v4().simple().to_string();
            let auth_header = challenge.authorization_header(
                "POST",
                &self.endpoint.request_uri(),
                self.credentials.username.expose(),
                self.credentials.password.expose(),
                1,
                &cnonce,
            )?;

            self.http
                .post(self.endpoint.url().clone())
                .header(CONTENT_TYPE, SOAP_CONTENT_TYPE)
                .header(AUTHORIZATION, auth_header)
                .body(soap_body.to_owned())
                .send()
                .await?
        } else {
            initial
        };

        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            drop(response);
            return Err(DashError::Unauthorized {
                reason: "controller rejected HTTP Digest credentials".to_owned(),
            });
        }

        let body = read_bounded_body(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            xml::check_soap_fault(&body)?;
            let detail = body.chars().take(240).collect();
            return Err(DashError::HttpStatus {
                status: status.as_u16(),
                detail,
            });
        }

        xml::check_soap_fault(&body)?;
        Ok(body)
    }
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<String, DashError> {
    if let Some(len) = response.content_length()
        && len as usize > limit
    {
        return Err(DashError::ResponseTooLarge { limit });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(DashError::ResponseTooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeDashServer;
    use hwfleet_oob_core::{
        PowerAction, PowerPolicy, PowerRequest, PowerState, SafetyGuard, TargetName,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    async fn test_client(user: &str, pass: &str) -> Result<(FakeDashServer, DashClient), TestErr> {
        let server = FakeDashServer::start(user, pass).await?;
        let endpoint = DashEndpoint::parse(&server.url(), false, Duration::from_secs(5))?;
        let credentials = DashCredentials::new(
            Secret::new("username", user)?,
            Secret::new("password", pass)?,
        );
        let client = DashClient::new(endpoint, credentials)?;
        Ok((server, client))
    }

    type TestErr = Box<dyn std::error::Error>;

    #[tokio::test]
    async fn client_reads_identify_power_and_inventory_with_single_item_pulls() -> TestResult {
        let (_server, client) = test_client("operator", "test-secret").await?;

        let id = client.identify().await?;
        assert_eq!(id.product_vendor, "SyntheticDASH");
        assert_eq!(id.dash_version, "1.2.0");

        let power = client.power_status().await?;
        assert_eq!(power.power_state, PowerState::On);
        assert!(!power.available_requested_states.is_empty());

        let inv = client.hardware_inventory().await?;
        assert_eq!(inv.memory.len(), 2);
        assert_eq!(inv.sensors.len(), 2);
        assert_eq!(inv.fans.len(), 2);
        assert!(inv.total_memory_bytes() > 0);
        assert!(inv.bios.is_some());
        assert!(inv.chassis.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn client_rejects_wrong_password() -> TestResult {
        let _server = FakeDashServer::start("operator", "right-secret").await?;
        let endpoint = DashEndpoint::parse(&_server.url(), false, Duration::from_secs(5))?;
        let credentials = DashCredentials::new(
            Secret::new("username", "operator")?,
            Secret::new("password", "wrong-secret")?,
        );
        let client = DashClient::new(endpoint, credentials)?;

        let res = client.identify().await;
        assert!(
            matches!(res, Err(DashError::Unauthorized { .. })),
            "expected unauthorized, got {res:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn client_executes_permitted_power_change_against_fake_server() -> TestResult {
        let (server, client) = test_client("operator", "test-secret").await?;
        let target = TargetName::parse("node-a")?;
        let permit = SafetyGuard::authorize(
            PowerPolicy::new(true),
            PowerRequest {
                target,
                action: PowerAction::OffHard,
                confirm: true,
                caller: "unit-test".to_owned(),
            },
        )?;

        let receipt = client.request_power_state_change(&permit).await?;
        assert_eq!(receipt.return_value, 0);
        assert_eq!(receipt.action, PowerAction::OffHard);

        let after = client.power_status().await?;
        assert_eq!(after.power_state, PowerState::OffHard);
        assert_eq!(server.recorded_power_actions().await, vec![6]);
        Ok(())
    }

    #[tokio::test]
    async fn client_collects_inline_items_from_enumerate_with_context() -> TestResult {
        let (server, client) = test_client("operator", "test-secret").await?;
        server.set_inline_enumerate(true).await;

        let inv = client.hardware_inventory().await?;
        assert_eq!(inv.memory.len(), 2);
        assert_eq!(inv.sensors.len(), 2);
        assert_eq!(inv.fans.len(), 2);
        assert!(inv.bios.is_some());

        let power = client.power_status().await?;
        assert_eq!(power.power_state, PowerState::On);
        Ok(())
    }
}
