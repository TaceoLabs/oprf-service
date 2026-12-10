//! Common cryptographic types used in the OPRF-nullifier service.
//!
//! This module defines the public keys, identifiers, commitments and
//! ciphertext structures exchanged between participants in the OPRF-
//! nullifier service.
//!
//! Main types:
//! * [`PartyId`]
//! * [`EphemeralEncryptionPublicKey`]
//! * [`OprfPublicKey`]
//! * [`SecretGenCommitment`]
//! * `SecretGenCiphertexts` / `SecretGenCiphertext` (requires the `chain` feature)

use std::fmt;

use ark_serde_compat::babyjubjub;
use ark_serialize::CanonicalDeserialize;
use ark_serialize::CanonicalSerialize;
#[cfg(feature = "chain")]
use circom_types::{ark_bn254::Bn254, groth16::Proof};
use oprf_core::{
    babyjubjub::{InvalidPoint, Point},
    ddlog_equality::shamir::DLogShareShamir,
};
use serde::{Deserialize, Serialize};

use crate::{Curve, ShareEpoch, api::OprfPublicKeyWithEpoch};

/// The party id of the OPRF node.
#[derive(Debug, Clone, Serialize, Deserialize, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartyId(pub u16);

/// The ephemeral public key of an OPRF node.
///
/// Can only be constructed if on curve and on correct subgroup.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Hash, PartialEq, Eq)]
#[serde(transparent)]
pub struct EphemeralEncryptionPublicKey(
    #[serde(with = "babyjubjub::affine")] ark_babyjubjub::EdwardsAffine,
);

/// The OPRF public-key.
///
/// Constructed by multiplying the `BabyJubJub` generator with the secret shared among the OPRF nodes.
#[derive(
    Debug,
    Clone,
    Copy,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    Hash,
    CanonicalSerialize,
    CanonicalDeserialize,
)]
#[serde(transparent)]
pub struct OprfPublicKey(#[serde(with = "babyjubjub::affine")] ark_babyjubjub::EdwardsAffine);

/// The public contribution of one OPRF node for the first round of the OPRF-nullifier generation protocol.
///
/// Contains the public commitments to the random share and the
/// polynomial. Additionally, contains an ephemeral public key for this
/// key-generation. Nodes should use this public key to encrypt the ciphertexts
/// for round2.
///
/// See [Appendix B.2 of our design document](https://github.com/TaceoLabs/nullifier-oracle-service/blob/491416de204dcad8d46ee1296d59b58b5be54ed9/docs/oprf.pdf)
/// for more information about the OPRF-nullifier generation protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGenCommitment {
    #[serde(with = "babyjubjub::affine")]
    /// The commitment to the random value sampled by the node.
    pub comm_share: ark_babyjubjub::EdwardsAffine,
    #[serde(with = "ark_serde_compat::field")]
    /// The commitment to the polynomial used to hide the sampled secret.
    pub comm_coeffs: ark_babyjubjub::Fq,
    /// The ephemeral public key for this key generation.
    pub eph_pub_key: EphemeralEncryptionPublicKey,
}

/// The public contribution of one OPRF node for the second round of the OPRF-nullifier generation protocol.
///
/// Contains ciphertexts for all OPRF nodes (including the node itself) with the evaluations
/// of the polynomial generated in the first round. The ciphertexts of the nodes
/// is sorted according to their respective party ID.
#[cfg(feature = "chain")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGenCiphertexts {
    /// The proof that the ciphertexts were computed correctly
    pub proof: Proof<Bn254>,
    /// All ciphers for nodes (including node itself).
    pub ciphers: Vec<SecretGenCiphertext>,
}

/// A ciphertext for an OPRF node used in round 2 of the OPRF-nullifier generation protocol.
///
/// Contains the [`EphemeralEncryptionPublicKey`] of the sender, the ciphertext itself, and a nonce.
#[cfg(feature = "chain")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGenCiphertext {
    #[serde(with = "ark_serde_compat::field")]
    /// The nonce used during encryption.
    pub nonce: ark_babyjubjub::Fq,
    #[serde(with = "ark_serde_compat::field")]
    /// The ciphertext.
    pub cipher: ark_babyjubjub::Fq,
    #[serde(with = "babyjubjub::affine")]
    /// The commitment to the encrypted value. Computed as xG, where x
    /// is the plaintext and G the generator of `BabyJubJub`.
    pub commitment: ark_babyjubjub::EdwardsAffine,
}

impl PartyId {
    /// Converts to a `u16`.
    #[must_use]
    pub const fn into_inner(self) -> u16 {
        self.0
    }
}

impl From<ark_babyjubjub::EdwardsAffine> for OprfPublicKey {
    fn from(value: ark_babyjubjub::EdwardsAffine) -> Self {
        Self(value)
    }
}

impl OprfPublicKey {
    /// Create a new `NullifierKey` by wrapping an `BabyJubJub` Point.
    #[must_use]
    pub fn new(value: ark_babyjubjub::EdwardsAffine) -> Self {
        Self::from(value)
    }

    /// Gets the inner value (a `BabyJubJub` point in Affine representation).
    pub const fn inner(self) -> ark_babyjubjub::EdwardsAffine {
        self.0
    }
}

impl EphemeralEncryptionPublicKey {
    /// Create a new `EphemeralEncryptionPublicKey` by wrapping an `BabyJubJub` Point.
    ///
    /// Checks if the the point is on the curve and in correct subgroup.
    /// Returns an error iff those checks fail.
    ///
    /// # Errors
    /// Returns an error if the provided point is not on the curve or not in the prime module sub-group.
    pub fn new(value: ark_babyjubjub::EdwardsAffine) -> eyre::Result<Self> {
        Self::try_from(value)
    }

    /// Create a new `EphemeralEncryptionPublicKey` by wrapping an `BabyJubJub` Point.
    ///
    /// Does **not** check if the the point is on the curve and in correct subgroup.
    /// Only use this function if you know what you are doing.
    /// Prefer [`Self::new`].
    #[must_use]
    pub const fn new_unchecked(value: ark_babyjubjub::EdwardsAffine) -> Self {
        Self(value)
    }

    /// Gets the inner value (a `BabyJubJub` point in Affine representation).
    pub const fn inner(self) -> ark_babyjubjub::EdwardsAffine {
        self.0
    }
}

impl TryFrom<ark_babyjubjub::EdwardsAffine> for EphemeralEncryptionPublicKey {
    type Error = eyre::Report;

    fn try_from(value: ark_babyjubjub::EdwardsAffine) -> Result<Self, Self::Error> {
        if !value.is_on_curve() {
            eyre::bail!("PublicKey is not on curve!");
        }
        if !value.is_in_correct_subgroup_assuming_on_curve() {
            eyre::bail!("PublicKey is not in correct subgroup!");
        }
        Ok(Self(value))
    }
}

impl fmt::Display for OprfPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format!("OprfPublicKey({})", self.0))
    }
}

impl fmt::Display for EphemeralEncryptionPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format!("EphemeralEncryptionPublicKey({})", self.0))
    }
}

#[cfg(feature = "chain")]
impl SecretGenCiphertexts {
    /// Creates a new instance by wrapping the provided value.
    #[must_use]
    pub const fn new(proof: Proof<Bn254>, ciphers: Vec<SecretGenCiphertext>) -> Self {
        Self { proof, ciphers }
    }
}

#[cfg(feature = "chain")]
impl SecretGenCiphertext {
    /// Creates a new ciphertext contribution for an OPRF node by wrapping a nonce, a ciphertext and a commitment to the plain text.
    #[must_use]
    pub const fn new(
        cipher: ark_babyjubjub::Fq,
        commitment: ark_babyjubjub::EdwardsAffine,
        nonce: ark_babyjubjub::Fq,
    ) -> Self {
        Self {
            nonce,
            cipher,
            commitment,
        }
    }
}

impl fmt::Display for PartyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format!("PartyId({})", self.0))
    }
}

impl From<u16> for PartyId {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<PartyId> for u16 {
    fn from(value: PartyId) -> Self {
        value.0
    }
}

/// The cryptographic material for one OPRF key.
///
/// Stores:
/// * The [`DLogShareShamir`].
/// * The public key, validated to be in the prime-order subgroup.
/// * The [`ShareEpoch`].
#[derive(Clone)]
pub struct OprfKeyMaterial {
    share: DLogShareShamir<Curve>,
    public_key: Point,
    epoch: ShareEpoch,
}

impl fmt::Debug for OprfKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OprfKeyMaterial")
            .field("share", &"[redacted]")
            .field("public_key", &self.public_key)
            .field("epoch", &self.epoch)
            .finish()
    }
}

impl OprfKeyMaterial {
    /// Creates a new [`OprfKeyMaterial`] from the provided [`DLogShareShamir`], [`OprfPublicKey`], and [`ShareEpoch`].
    ///
    /// # Errors
    /// If the public key is not on the curve or not in the prime-order subgroup.
    pub fn new(
        share: DLogShareShamir<Curve>,
        oprf_public_key: OprfPublicKey,
        epoch: ShareEpoch,
    ) -> Result<Self, InvalidPoint> {
        Ok(Self {
            share,
            public_key: Point::try_from(oprf_public_key.inner())?,
            epoch,
        })
    }

    /// Returns the latest [`ShareEpoch`].
    #[must_use]
    pub const fn epoch(&self) -> ShareEpoch {
        self.epoch
    }

    /// Returns the [`DLogShareShamir`].
    #[must_use]
    pub fn share(&self) -> DLogShareShamir<Curve> {
        self.share.clone()
    }

    /// Returns `true` iff the the material contains the requested epoch.
    #[must_use]
    pub fn is_epoch(&self, epoch: ShareEpoch) -> bool {
        self.epoch == epoch
    }

    /// Returns the [`OprfPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> OprfPublicKey {
        OprfPublicKey(self.public_key.into())
    }

    /// Returns the public key as a group element.
    #[must_use]
    pub const fn public_key_point(&self) -> Point {
        self.public_key
    }

    /// Returns the [`OprfPublicKeyWithEpoch`].
    #[must_use]
    pub fn public_key_with_epoch(&self) -> OprfPublicKeyWithEpoch {
        OprfPublicKeyWithEpoch {
            key: self.public_key(),
            epoch: self.epoch,
        }
    }
}
