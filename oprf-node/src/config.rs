//! The configuration of the node, loaded from `TACEO_OPRF_NODE__*` environment variables with
//! `__` as separator, e.g.
//! `TACEO_OPRF_NODE__MODULES__SESSION__URL=http://authenticator:8080/v1/authenticate/session`.

use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use nodes_common::postgres::PostgresConfig;
use oprf_service::{
    config::OprfNodeServiceConfig, remote_authenticator::RemoteAuthenticatorConfig,
    secret_manager::postgres::StorageReadConfig,
};
use serde::Deserialize;

/// The prefix of the environment variables the node is configured with.
pub const ENV_PREFIX: &str = "TACEO_OPRF_NODE";

/// The configuration of the node.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct OprfNodeConfig {
    /// The address the HTTP server binds to.
    #[serde(default = "OprfNodeConfig::default_bind_addr")]
    pub bind_addr: SocketAddr,
    /// How long the node waits for its server to shut down.
    #[serde(default = "OprfNodeConfig::default_max_wait_time_shutdown")]
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub max_wait_time_shutdown: Duration,
    /// The configuration of the OPRF service.
    pub service: OprfNodeServiceConfig,
    /// The database holding the OPRF key shares.
    pub postgres: PostgresConfig,
    /// The storage formats the node reads shares in; defaults to `direct` only.
    #[serde(default)]
    pub storage: StorageReadConfig,
    /// The base URLs of all nodes, for the delegate routes.
    #[serde(default)]
    pub node_urls: Vec<String>,
    /// The remote authenticators by module name; each module is served at `/api/{name}`.
    pub modules: BTreeMap<String, RemoteAuthenticatorConfig>,
}

impl OprfNodeConfig {
    /// Loads the configuration from the environment.
    ///
    /// # Errors
    /// Returns an error if the configuration is missing or malformed.
    pub fn from_env() -> Result<Self, ::config::ConfigError> {
        Self::from_source(env_source())
    }

    /// Checks what the types cannot express.
    ///
    /// # Errors
    /// Returns an error describing the first violated rule.
    pub fn validate(&self) -> eyre::Result<()> {
        eyre::ensure!(!self.modules.is_empty(), "no modules configured");
        for (name, module) in &self.modules {
            eyre::ensure!(
                is_valid_module_name(name),
                "module name {name:?} must match [a-z][a-z0-9_]*"
            );
            eyre::ensure!(
                !module.delegate || !self.node_urls.is_empty(),
                "module {name} delegates, but no node_urls are configured"
            );
            let max_duration = module.max_duration();
            eyre::ensure!(
                max_duration < self.service.session_lifetime,
                "authenticating for module {name} can take up to {max_duration:?}, which must be shorter than the session lifetime of {:?}",
                self.service.session_lifetime
            );
        }
        Ok(())
    }

    fn from_source(source: ::config::Environment) -> Result<Self, ::config::ConfigError> {
        ::config::Config::builder()
            .add_source(source)
            .build()?
            .try_deserialize()
    }

    fn default_bind_addr() -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 4321))
    }

    const fn default_max_wait_time_shutdown() -> Duration {
        Duration::from_secs(10)
    }
}

fn env_source() -> ::config::Environment {
    ::config::Environment::with_prefix(ENV_PREFIX)
        .separator("__")
        .list_separator(",")
        .with_list_parse_key("node_urls")
        .with_list_parse_key("storage.allowed_storage_formats")
        .try_parsing(true)
}

fn is_valid_module_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use oprf_service::remote_authenticator::RemoteAuthenticatorConfig;

    use super::*;

    const PREFIX: &str = "TACEO_OPRF_NODE__";

    #[test]
    fn parses_modules_from_env() {
        let config = config_from_env(&[
            (
                "MODULES__CREDENTIAL_BLINDING_FACTOR__URL",
                "http://auth:8080/v1/authenticate/credential_blinding_factor",
            ),
            (
                "MODULES__SESSION__URL",
                "http://auth:8080/v1/authenticate/session",
            ),
            ("MODULES__SESSION__DELEGATE", "true"),
            ("NODE_URLS", "http://a,http://b"),
        ])
        .expect("can parse config");

        assert_eq!(
            config.modules.keys().collect::<Vec<_>>(),
            ["credential_blinding_factor", "session"]
        );
        let session = &config.modules["session"];
        assert!(session.delegate, "session does not delegate");
        assert_eq!(
            session.url.as_str(),
            "http://auth:8080/v1/authenticate/session"
        );
        assert!(
            !config.modules["credential_blinding_factor"].delegate,
            "delegate is not off by default"
        );
        assert_eq!(config.node_urls, ["http://a", "http://b"]);
    }

    #[test]
    fn validate_accepts_valid_config() {
        valid_config().validate().expect("config is valid");
    }

    #[test]
    fn validate_rejects_no_modules() {
        let mut config = valid_config();
        config.modules.clear();

        assert!(
            config.validate().is_err(),
            "config without modules accepted"
        );
    }

    #[test]
    fn validate_rejects_bad_module_names() {
        for name in ["Session", "1x", "a-b", ""] {
            let mut config = valid_config();
            config.modules.insert(name.to_owned(), module(false));

            assert!(config.validate().is_err(), "module name {name:?} accepted");
        }
    }

    #[test]
    fn validate_rejects_delegate_without_node_urls() {
        let mut config = valid_config();
        config.modules.insert("delegating".to_owned(), module(true));
        config.node_urls.clear();

        assert!(
            config.validate().is_err(),
            "delegate without node urls accepted"
        );
    }

    #[test]
    fn validate_rejects_authenticator_slower_than_session() {
        let mut config = valid_config();
        config.service.session_lifetime = Duration::from_secs(19);

        assert!(
            config.validate().is_err(),
            "authenticator slower than the session accepted"
        );
    }

    fn valid_config() -> OprfNodeConfig {
        config_from_env(&[
            (
                "MODULES__SESSION__URL",
                "http://auth:8080/v1/authenticate/session",
            ),
            ("MODULES__SESSION__DELEGATE", "true"),
            ("NODE_URLS", "http://a,http://b"),
        ])
        .expect("can parse config")
    }

    fn module(delegate: bool) -> RemoteAuthenticatorConfig {
        let mut module = RemoteAuthenticatorConfig::with_default_values(
            "http://auth:8080/v1/authenticate"
                .parse()
                .expect("is a URL"),
        );
        module.delegate = delegate;
        module
    }

    fn config_from_env(vars: &[(&str, &str)]) -> Result<OprfNodeConfig, ::config::ConfigError> {
        let required = [
            ("SERVICE__ENVIRONMENT", "dev"),
            ("SERVICE__VERSION_REQ", ">=0.1.0"),
            ("POSTGRES__CONNECTION_STRING", "postgres://localhost/oprf"),
        ];
        let vars: HashMap<String, String> = required
            .iter()
            .chain(vars)
            .map(|(key, value)| (format!("{PREFIX}{key}"), (*value).to_owned()))
            .collect();
        OprfNodeConfig::from_source(env_source().source(Some(vars)))
    }
}
