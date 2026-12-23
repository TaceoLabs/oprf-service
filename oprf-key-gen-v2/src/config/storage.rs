//! How the key-gen stores secret database columns.

use oprf_store::{StorageReadConfig, WrappingKeyConfig, format::StorageFormat};
use serde::Deserialize;

/// How key-gen stores secret database columns.
///
/// Deserialized from the fields of [`StorageReadConfig`] and `storage_write_format` (default
/// `direct`), the format written, which must be one of the allowed formats.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawStorageConfig")]
#[non_exhaustive]
pub enum StorageConfig {
    /// Reads and writes `direct` only; no wrapping key is used.
    #[default]
    Direct,
    /// Reads `envelopeV1`; what else is read and what is written depends on `mode`.
    Envelope {
        /// The formats read and written.
        mode: EnvelopeMode,
        /// The key wrapping the data keys.
        key: WrappingKeyConfig,
    },
}

/// The formats key-gen reads and writes when `envelopeV1` is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeMode {
    /// Reads `direct` and `envelopeV1`, writes `direct`.
    WriteDirect,
    /// Reads `direct` and `envelopeV1`, writes `envelopeV1`.
    WriteEnvelope,
    /// Reads and writes `envelopeV1` only.
    EnvelopeOnly,
}

/// The format to write is not among the formats that are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("storage_write_format {0} must be contained in allowed_storage_formats")]
#[non_exhaustive]
pub struct WriteFormatNotAllowed(StorageFormat);

/// The fields [`StorageConfig`] is deserialized from.
#[derive(Deserialize)]
struct RawStorageConfig {
    #[serde(flatten)]
    read: StorageReadConfig,
    #[serde(default = "default_storage_write_format")]
    storage_write_format: StorageFormat,
}

impl TryFrom<RawStorageConfig> for StorageConfig {
    type Error = WriteFormatNotAllowed;

    fn try_from(raw: RawStorageConfig) -> Result<Self, Self::Error> {
        let write = raw.storage_write_format;
        let (mode, key) = match (raw.read, write) {
            (StorageReadConfig::Direct, StorageFormat::Direct) => return Ok(Self::Direct),
            (
                StorageReadConfig::Envelope {
                    read_direct: true,
                    key,
                },
                StorageFormat::Direct,
            ) => (EnvelopeMode::WriteDirect, key),
            (StorageReadConfig::Envelope { read_direct, key }, StorageFormat::EnvelopeV1) => {
                let mode = if read_direct {
                    EnvelopeMode::WriteEnvelope
                } else {
                    EnvelopeMode::EnvelopeOnly
                };
                (mode, key)
            }
            _ => return Err(WriteFormatNotAllowed(write)),
        };
        Ok(Self::Envelope { mode, key })
    }
}

impl EnvelopeMode {
    /// The formats accepted when reading.
    #[must_use]
    pub const fn allowed(self) -> &'static [StorageFormat] {
        match self {
            Self::WriteDirect | Self::WriteEnvelope => {
                &[StorageFormat::Direct, StorageFormat::EnvelopeV1]
            }
            Self::EnvelopeOnly => &[StorageFormat::EnvelopeV1],
        }
    }

    /// The format written.
    #[must_use]
    pub const fn write(self) -> StorageFormat {
        match self {
            Self::WriteDirect => StorageFormat::Direct,
            Self::WriteEnvelope | Self::EnvelopeOnly => StorageFormat::EnvelopeV1,
        }
    }
}

const fn default_storage_write_format() -> StorageFormat {
    StorageFormat::Direct
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const KEY_ARN: &str =
        "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    const MASTER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn parse(value: serde_json::Value) -> Result<StorageConfig, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    fn envelope(mode: EnvelopeMode) -> StorageConfig {
        StorageConfig::Envelope {
            mode,
            key: WrappingKeyConfig::parse(Some(KEY_ARN.to_owned()), None, None).expect("valid ARN"),
        }
    }

    #[test]
    fn parses_every_valid_combination() {
        assert_eq!(parse(json!({})), Ok(StorageConfig::Direct));
        // A wrapping key that is not needed is ignored.
        assert_eq!(
            parse(json!({ "kms_key_arn": KEY_ARN })),
            Ok(StorageConfig::Direct)
        );
        assert_eq!(
            parse(json!({ "storage_master_key": MASTER_KEY })),
            Ok(StorageConfig::Direct)
        );
        for (allowed, write, mode) in [
            (
                json!(["direct", "envelopeV1"]),
                "direct",
                EnvelopeMode::WriteDirect,
            ),
            (
                json!(["direct", "envelopeV1"]),
                "envelopeV1",
                EnvelopeMode::WriteEnvelope,
            ),
            (
                json!(["envelopeV1"]),
                "envelopeV1",
                EnvelopeMode::EnvelopeOnly,
            ),
        ] {
            let parsed = parse(json!({
                "allowed_storage_formats": allowed,
                "storage_write_format": write,
                "kms_key_arn": KEY_ARN,
            }));
            assert_eq!(parsed, Ok(envelope(mode)));
            assert_eq!(mode.write().as_str(), write);
        }
    }

    #[test]
    fn rejects_invalid_combinations() {
        let both = json!(["direct", "envelopeV1"]);
        for (config, field) in [
            (
                json!({ "allowed_storage_formats": [] }),
                "allowed_storage_formats",
            ),
            (
                json!({ "storage_write_format": "envelopeV1" }),
                "storage_write_format",
            ),
            (
                json!({ "allowed_storage_formats": ["envelopeV1"], "kms_key_arn": KEY_ARN }),
                "storage_write_format",
            ),
            (
                json!({ "allowed_storage_formats": both }),
                "kms_key_arn or storage_master_key",
            ),
            (
                json!({
                    "allowed_storage_formats": both,
                    "kms_key_arn": KEY_ARN,
                    "storage_master_key": MASTER_KEY,
                }),
                "mutually exclusive",
            ),
            (
                json!({ "allowed_storage_formats": both, "kms_key_arn": "alias/oprf" }),
                "full key ARN",
            ),
            (
                json!({
                    "allowed_storage_formats": both,
                    "kms_key_arn": "arn:aws:kms:eu-west-1:111122223333:alias/oprf",
                }),
                "kms_key_arn",
            ),
        ] {
            let err = parse(config.clone()).expect_err("invalid config");
            assert!(
                err.contains(field),
                "{config}: the error must name {field}: {err}"
            );
        }
    }

    #[test]
    fn accepts_master_key_instead_of_kms_key_arn() {
        let parsed = parse(json!({
            "allowed_storage_formats": ["envelopeV1"],
            "storage_write_format": "envelopeV1",
            "storage_master_key": MASTER_KEY,
        }))
        .expect("master key is enough");
        let StorageConfig::Envelope { mode, key } = parsed else {
            panic!("expected an envelope config, got {parsed:?}");
        };
        assert_eq!(mode, EnvelopeMode::EnvelopeOnly);
        assert!(matches!(key, WrappingKeyConfig::Local(_)), "{key:?}");
    }

    #[test]
    fn rejects_invalid_master_key_without_echoing_it() {
        for bad in ["abcd", &MASTER_KEY.replace('0', "g"), &"11".repeat(32)] {
            let err = parse(json!({
                "allowed_storage_formats": ["direct", "envelopeV1"],
                "storage_master_key": bad,
            }))
            .expect_err("rejected");
            assert!(err.contains("storage_master_key"), "{err}");
            assert!(!err.contains(bad), "the error must not contain the key");
        }
    }
}
