//! Configuration types for a TACEO:OPRF key-gen instance.

use secrecy::SecretString;
use serde::Deserialize;

/// The configuration for TACEO:OPRF key-gen functionality.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct OprfKeyGenServiceConfig {
    /// Hex-encoded wallet private key (with or without 0x prefix).
    pub wallet_private_key: SecretString,
}
