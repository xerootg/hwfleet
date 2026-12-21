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
    ///
    /// `/metrics` is served without authentication (Prometheus scrape convention);
    /// restrict this endpoint at the network layer.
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
        // Resolve the auth token before any target credential I/O so an `auth:`
        // misconfiguration is reported first and never shadowed by a target error.
        let auth_token = match auth_token {
            None => None,
            Some(result) => Some(result?),
        };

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

        if auth_token.is_none() && !listen.ip().is_loopback() {
            return Err(ServiceError::Config(
                "listen is non-loopback but no auth token is configured; set auth.token_env or \
                 auth.token_file (unauthenticated serving is loopback-only)"
                    .to_owned(),
            ));
        }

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
    let username = if let (Some(env), Some(file)) = (&creds.username_env, &creds.username_file) {
        return Err(ServiceError::Config(format!(
            "credentials set both username_env ({env}) and username_file ({file}); pick one source"
        )));
    } else if let Some(env) = &creds.username_env {
        SecretSource::validate(env, "credentials.username_env")?
    } else if let Some(file) = &creds.username_file {
        SecretSource::validate_path(file, "credentials.username_file")?
    } else {
        return Err(ServiceError::Config(
            "credentials need username_env or username_file".to_owned(),
        ));
    };
    let password = if let (Some(env), Some(file)) = (&creds.password_env, &creds.password_file) {
        return Err(ServiceError::Config(format!(
            "credentials set both password_env ({env}) and password_file ({file}); pick one source"
        )));
    } else if let Some(env) = &creds.password_env {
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

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn file_config(
        listen: &str,
        auth: &str,
        credentials: &str,
    ) -> Result<ConfigFile, Box<dyn std::error::Error>> {
        Ok(serde_saphyr::from_str(&format!(
            "listen: \"{listen}\"\n{auth}targets:\n  - name: node-a\n    endpoint: \"https://192.0.2.10:664/wsman\"\n    tls_insecure: true\n    credentials:\n{credentials}\n"
        ))?)
    }

    fn expect_config_err(
        result: Result<OobConfig, ServiceError>,
        needle: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let err = match result {
            Err(err) => err,
            Ok(_) => return Err(format!("expected config error containing {needle:?}").into()),
        };
        let text = err.to_string();
        assert!(text.contains(needle), "unexpected error: {text}");
        Ok(())
    }

    #[test]
    fn rejects_both_env_and_file_for_one_credential() -> TestResult {
        let file = file_config(
            "127.0.0.1:8080",
            "",
            "      username_env: NODE_A_DASH_USER\n      username_file: /run/secrets/node-a-user\n      password_env: NODE_A_DASH_PASS",
        )?;
        expect_config_err(OobConfig::validate(file), "both username_env")?;

        let file = file_config(
            "127.0.0.1:8080",
            "",
            "      username_env: NODE_A_DASH_USER\n      password_env: NODE_A_DASH_PASS\n      password_file: /run/secrets/node-a-pass",
        )?;
        expect_config_err(OobConfig::validate(file), "both password_env")
    }

    #[test]
    fn fails_fast_on_missing_credential_env() -> TestResult {
        let file = file_config(
            "127.0.0.1:8080",
            "",
            "      username_env: NODE_A_DASH_USER\n      password_env: NODE_A_DASH_PASS",
        )?;
        expect_config_err(OobConfig::validate(file), "NODE_A_DASH_USER is not set")
    }

    #[test]
    fn rejects_both_env_and_file_for_auth_token() -> TestResult {
        let dir = tempfile::tempdir()?;
        let user_path = dir.path().join("user");
        let pass_path = dir.path().join("pass");
        std::fs::write(&user_path, "operator")?;
        std::fs::write(&pass_path, "test-secret")?;
        let file = file_config(
            "127.0.0.1:8080",
            "auth:\n  token_env: HWFLEET_OOB_AUTH_TOKEN\n  token_file: /run/secrets/hwfleet-oob-token\n",
            &format!(
                "      username_file: {}\n      password_file: {}",
                user_path.display(),
                pass_path.display()
            ),
        )?;
        expect_config_err(OobConfig::validate(file), "auth sets both token_env")
    }

    #[test]
    fn refuses_non_loopback_listen_without_auth_token() -> TestResult {
        let dir = tempfile::tempdir()?;
        let user_path = dir.path().join("user");
        let pass_path = dir.path().join("pass");
        std::fs::write(&user_path, "operator")?;
        std::fs::write(&pass_path, "test-secret")?;
        let file = file_config(
            "0.0.0.0:8080",
            "",
            &format!(
                "      username_file: {}\n      password_file: {}",
                user_path.display(),
                pass_path.display()
            ),
        )?;
        expect_config_err(
            OobConfig::validate(file),
            "unauthenticated serving is loopback-only",
        )
    }

    #[test]
    fn accepts_non_loopback_listen_with_auth_token_file() -> TestResult {
        let dir = tempfile::tempdir()?;
        let user_path = dir.path().join("user");
        let pass_path = dir.path().join("pass");
        let token_path = dir.path().join("token");
        std::fs::write(&user_path, "operator")?;
        std::fs::write(&pass_path, "test-secret")?;
        std::fs::write(&token_path, "token-value")?;
        let file = file_config(
            "0.0.0.0:8080",
            &format!("auth:\n  token_file: {}\n", token_path.display()),
            &format!(
                "      username_file: {}\n      password_file: {}",
                user_path.display(),
                pass_path.display()
            ),
        )?;
        let config = OobConfig::validate(file)?;
        assert!(config.auth_token.is_some());
        assert_eq!(config.targets.len(), 1);
        Ok(())
    }
}
