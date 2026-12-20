//! Configuration file schema and one-shot validation into runtime types.
//!
//! The YAML file is parsed with [`serde_saphyr`] into [`ConfigFile`], then validated
//! into [`OobConfig`]: addresses parse into [`SocketAddr`], target names into
//! [`TargetName`], endpoints into [`DashEndpoint`], and credential sources are
//! resolved immediately from environment variables or secret files so startup
//! fails fast instead of failing at first use.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use hwfleet_oob_core::{PowerPolicy, Secret, TargetName};
use hwfleet_oob_dash::{DashCredentials, DashEndpoint};
use serde::Deserialize;

use crate::error::ServiceError;

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_METRICS_LISTEN: &str = "0.0.0.0:9090";
const DEFAULT_SCRAPE_INTERVAL_SECS: u64 = 60;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;
const MAX_SOURCE_LENGTH: usize = 4096;

/// Raw configuration file schema.
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigFile {
    /// Listen address for the MCP and health endpoints.
    pub listen: Option<String>,
    /// Listen address for the Prometheus `/metrics` endpoint.
    pub metrics_listen: Option<String>,
    /// Background scrape interval in seconds.
    pub scrape_interval_secs: Option<u64>,
    /// Per-controller request timeout in seconds.
    pub request_timeout_secs: Option<u64>,
    /// Bearer-token authentication for the MCP endpoint.
    pub auth: Option<AuthConfigFile>,
    /// Managed targets.
    pub targets: Vec<TargetConfigFile>,
}

/// Raw MCP authentication configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfigFile {
    /// Name of the environment variable holding the bearer token.
    pub token_env: Option<String>,
    /// Path of a file holding the bearer token (mounted Secret).
    pub token_file: Option<String>,
}

/// Raw credentials configuration for one target.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CredentialsConfigFile {
    /// Environment variable holding the digest-auth username.
    pub username_env: Option<String>,
    /// Environment variable holding the digest-auth password.
    pub password_env: Option<String>,
    /// File holding the digest-auth username.
    pub username_file: Option<String>,
    /// File holding the digest-auth password.
    pub password_file: Option<String>,
}

/// Raw configuration for one target.
#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfigFile {
    /// Unique target name used in logs, metrics, and MCP tools.
    pub name: String,
    /// WS-Man endpoint (`http://host:623/wsman` or `https://host:664/wsman`).
    pub endpoint: String,
    /// Accept self-signed controller TLS certificates (explicit opt-in).
    pub tls_insecure: Option<bool>,
    /// Allow power-changing MCP tools on this target (default `false`).
    pub allow_power_control: Option<bool>,
    /// Digest-auth credential sources.
    pub credentials: CredentialsConfigFile,
}

/// A credential source reference from configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SecretSource {
    /// Environment variable name.
    Env(String),
    /// File path holding the value (mounted Secret).
    File(String),
}

impl SecretSource {
    /// Validates a source reference (non-empty, bounded, plausible name).
    fn validate(raw: &str, field: &'static str) -> Result<Self, ServiceError> {
        if raw.is_empty() || raw.len() > MAX_SOURCE_LENGTH {
            return Err(ServiceError::Config(format!(
                "{field} must be a non-empty name or path of at most {MAX_SOURCE_LENGTH} characters"
            )));
        }
        Ok(Self::Env(raw.to_owned()))
    }

    fn validate_path(raw: &str, field: &'static str) -> Result<Self, ServiceError> {
        if raw.is_empty() || raw.len() > MAX_SOURCE_LENGTH {
            return Err(ServiceError::Config(format!(
                "{field} must be a non-empty file path of at most {MAX_SOURCE_LENGTH} characters"
            )));
        }
        Ok(Self::File(raw.to_owned()))
    }

    /// Resolves the source into a redacted [`Secret`].
    fn resolve(&self) -> Result<Secret, ServiceError> {
        match self {
            Self::Env(name) => {
                let raw = match std::env::var(name) {
                    Ok(value) => value,
                    Err(std::env::VarError::NotPresent) => {
                        return Err(ServiceError::Config(format!(
                            "credential environment variable {name} is not set"
                        )));
                    }
                    Err(std::env::VarError::NotUnicode(_)) => {
                        return Err(ServiceError::Config(format!(
                            "credential environment variable {name} holds non-UTF-8 data"
                        )));
                    }
                };
                Secret::new(name.as_str(), raw).map_err(|err| ServiceError::Config(err.to_string()))
            }
            Self::File(path) => {
                let raw = std::fs::read_to_string(path).map_err(|err| {
                    ServiceError::Config(format!("credential file {path}: {err}"))
                })?;
                Secret::new(path.as_str(), raw).map_err(|err| ServiceError::Config(err.to_string()))
            }
        }
    }
}

/// Validated, resolved runtime configuration for the service.
#[derive(Debug)]
pub struct OobConfig {
    /// Listen address for the MCP and health endpoints.
    pub listen: SocketAddr,
    /// Listen address for the Prometheus `/metrics` endpoint.
    pub metrics_listen: SocketAddr,
    /// Background scrape interval.
    pub scrape_interval: Duration,
    /// Bearer token protecting the MCP endpoint, if configured.
    pub auth_token: Option<Secret>,
    /// Validated targets in configuration order.
    pub targets: Vec<ValidatedTarget>,
}

impl OobConfig {
    /// Parses and validates a configuration file.
    pub fn load(path: &str) -> Result<Self, ServiceError> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| ServiceError::Config(format!("read {path}: {err}")))?;
        let file: ConfigFile = serde_saphyr::from_str(&text)
            .map_err(|err| ServiceError::Config(format!("parse {path}: {err}")))?;
        Self::validate(file)
    }

    /// Validates a raw configuration document.
    pub fn validate(file: ConfigFile) -> Result<Self, ServiceError> {
        let listen = parse_listen(file.listen, DEFAULT_LISTEN, "listen")?;
        let metrics_listen = parse_listen(
            file.metrics_listen,
            DEFAULT_METRICS_LISTEN,
            "metrics_listen",
        )?;
        if listen == metrics_listen {
            return Err(ServiceError::Config(
                "listen and metrics_listen must be distinct endpoints".to_owned(),
            ));
        }

        let scrape_secs = file
            .scrape_interval_secs
            .unwrap_or(DEFAULT_SCRAPE_INTERVAL_SECS);
        if scrape_secs == 0 {
            return Err(ServiceError::Config(
                "scrape_interval_secs must be at least 1".to_owned(),
            ));
        }
        let timeout_secs = file
            .request_timeout_secs
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS);
        if timeout_secs == 0 {
            return Err(ServiceError::Config(
                "request_timeout_secs must be at least 1".to_owned(),
            ));
        }

        let auth_token = file.auth.as_ref().map(|auth| {
            if let (Some(env), Some(file_path)) = (&auth.token_env, &auth.token_file) {
                Err(ServiceError::Config(format!(
                    "auth sets both token_env ({env}) and token_file ({file_path}); pick one source"
                )))
            } else if let Some(env) = &auth.token_env {
                SecretSource::validate(env, "auth.token_env").and_then(|src| src.resolve())
            } else if let Some(file_path) = &auth.token_file {
                SecretSource::validate_path(file_path, "auth.token_file")
                    .and_then(|src| src.resolve())
            } else {
                Err(ServiceError::Config(
                    "auth needs token_env or token_file".to_owned(),
                ))
            }
        });

        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for target in &file.targets {
            if !seen.insert(target.name.clone()) {
                return Err(ServiceError::Config(format!(
                    "duplicate target name {:?}",
                    target.name
                )));
            }
            let name = TargetName::parse(target.name.clone())
                .map_err(|err| ServiceError::Config(err.to_string()))?;
            let timeout = Duration::from_secs(timeout_secs);
            let endpoint = DashEndpoint::parse(
                &target.endpoint,
                target.tls_insecure.unwrap_or(false),
                timeout,
            )
            .map_err(|err| ServiceError::Config(err.to_string()))?;
            let policy = PowerPolicy::new(target.allow_power_control.unwrap_or(false));
            let credentials = resolve_credentials(&target.credentials)?;
            targets.push(ValidatedTarget {
                name,
                policy,
                endpoint,
                credentials,
            });
        }
        if targets.is_empty() {
            return Err(ServiceError::Config(
                "configuration must define at least one target".to_owned(),
            ));
        }

        let auth_token = match auth_token {
            None => None,
            Some(result) => Some(result?),
        };

        Ok(Self {
            listen,
            metrics_listen,
            scrape_interval: Duration::from_secs(scrape_secs),
            auth_token,
            targets,
        })
    }

    /// Returns the validated target with `name`, if configured.
    #[must_use]
    pub fn target(&self, name: &TargetName) -> Option<&ValidatedTarget> {
        self.targets.iter().find(|t| &t.name == name)
    }
}

/// One validated, ready-to-use target.
#[derive(Debug)]
pub struct ValidatedTarget {
    /// Validated target name.
    pub name: TargetName,
    /// Power-control policy (defaults to read-only).
    pub policy: PowerPolicy,
    /// Validated WS-Man endpoint.
    pub endpoint: DashEndpoint,
    /// Resolved redacted credentials.
    pub credentials: DashCredentials,
}

fn parse_listen(
    raw: Option<String>,
    default: &str,
    field: &'static str,
) -> Result<SocketAddr, ServiceError> {
    let text = raw.as_deref().unwrap_or(default);
    SocketAddr::from_str(text)
        .map_err(|err| ServiceError::Config(format!("{field} {text:?}: {err}")))
}

fn resolve_credentials(creds: &CredentialsConfigFile) -> Result<DashCredentials, ServiceError> {
    let username = if let Some(env) = &creds.username_env {
        SecretSource::validate(env, "credentials.username_env")?
    } else if let Some(file) = &creds.username_file {
        SecretSource::validate_path(file, "credentials.username_file")?
    } else {
        return Err(ServiceError::Config(
            "credentials need username_env or username_file".to_owned(),
        ));
    };
    let password = if let Some(env) = &creds.password_env {
        SecretSource::validate(env, "credentials.password_env")?
    } else if let Some(file) = &creds.password_file {
        SecretSource::validate_path(file, "credentials.password_file")?
    } else {
        return Err(ServiceError::Config(
            "credentials need password_env or password_file".to_owned(),
        ));
    };
    Ok(DashCredentials::new(
        username.resolve()?,
        password.resolve()?,
    ))
}
