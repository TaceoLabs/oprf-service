//! Brings a deployed `OprfKeyRegistry` to V3, the registry of the key generation without on-chain
//! verification, and starts, aborts and finalizes its sessions.
//!
//! The registry is used through `IOprfKeyRegistryV3` of `taceo-oprf-types`.

use alloy::{
    primitives::{Address, B256, Bytes},
    providers::{DynProvider, Provider as _},
    signers::{SignerSync as _, local::PrivateKeySigner},
    sol_types::{SolCall as _, SolStruct as _},
};
use eyre::Context as _;
use oprf_types::{
    OprfKeyId,
    chain::v3::{self, IOprfKeyRegistryV3},
};

use super::deploy_contract;

const FIRST_SESSION_ID: u32 = 1;

alloy::sol! {
    /// The functions of the V3 implementation that an upgrade needs. They are not part of
    /// `IOprfKeyRegistryV3`.
    #[sol(rpc)]
    interface OprfKeyRegistryV3Upgrade {
        function upgradeToAndCall(address newImplementation, bytes calldata data) external payable;
        function initializeV3(uint32 firstSessionId) external;
    }
}

/// Upgrades the V2 registry behind the proxy `oprf_key_registry` to V3.
///
/// V3 has no initializer for a fresh proxy: a new deployment is a V2 deployment that is upgraded.
/// The provider must sign as the owner of the registry.
///
/// # Errors
/// If the deployment of the V3 implementation or the upgrade transaction fails.
pub async fn upgrade_oprf_key_registry(
    provider: DynProvider,
    oprf_key_registry: Address,
) -> eyre::Result<()> {
    let implementation = deploy_contract(provider.clone(), creation_bytecode()?, Bytes::new())
        .await
        .context("failed to deploy OprfKeyRegistryV3 implementation")?;
    let init_data = OprfKeyRegistryV3Upgrade::initializeV3Call {
        firstSessionId: FIRST_SESSION_ID,
    }
    .abi_encode();
    let receipt = OprfKeyRegistryV3Upgrade::new(oprf_key_registry, provider)
        .upgradeToAndCall(implementation, Bytes::from(init_data))
        .send()
        .await?
        .get_receipt()
        .await?;
    if !receipt.status() {
        eyre::bail!("failed to upgrade the OprfKeyRegistry to V3");
    }
    Ok(())
}

fn creation_bytecode() -> eyre::Result<Bytes> {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/contracts/OprfKeyRegistryV3.hex"
    ))
    .trim()
    .parse()
    .context("while decoding the OprfKeyRegistryV3 bytecode")
}

/// Starts a key generation for `oprf_key_id` and returns the id of its session.
///
/// The provider must sign as a key-gen admin of the registry.
///
/// # Errors
/// If the transaction fails.
pub async fn init_key_gen(
    provider: DynProvider,
    oprf_key_registry: Address,
    oprf_key_id: OprfKeyId,
) -> eyre::Result<u32> {
    let registry = IOprfKeyRegistryV3::new(oprf_key_registry, provider);
    let init_key_gen = registry.initKeyGen(oprf_key_id.into_inner());
    let session_id = init_key_gen
        .call()
        .await
        .context("while simulating initKeyGen")?;
    let receipt = init_key_gen.send().await?.get_receipt().await?;
    if !receipt.status() {
        eyre::bail!("failed to start the key generation");
    }
    Ok(session_id)
}

/// Aborts the active session `session_id`.
///
/// The provider must sign as a key-gen admin of the registry.
///
/// # Errors
/// If the transaction fails.
pub async fn abort(
    provider: DynProvider,
    oprf_key_registry: Address,
    session_id: u32,
) -> eyre::Result<()> {
    let receipt = IOprfKeyRegistryV3::new(oprf_key_registry, provider)
        .abort(session_id)
        .send()
        .await?
        .get_receipt()
        .await?;
    if !receipt.status() {
        eyre::bail!("failed to abort session {session_id}");
    }
    Ok(())
}

/// Registers `result` with one signature per signer.
///
/// `signers` are the registered peers, ordered by party id. Each signs `result` as EIP-712 typed
/// data under the domain of the registry.
///
/// # Errors
/// If a signer fails or the transaction fails.
pub async fn finalize(
    provider: DynProvider,
    oprf_key_registry: Address,
    result: IOprfKeyRegistryV3::Result,
    signers: &[PrivateKeySigner],
) -> eyre::Result<()> {
    let chain_id = provider.get_chain_id().await?;
    let domain = v3::eip712_domain(chain_id, oprf_key_registry);
    let digest = result.eip712_signing_hash(&domain);
    let signatures = signers
        .iter()
        .map(|signer| sign(signer, digest))
        .collect::<eyre::Result<Vec<_>>>()?;
    let session_id = result.sessionId;
    let receipt = IOprfKeyRegistryV3::new(oprf_key_registry, provider)
        .finalize(result, signatures)
        .send()
        .await?
        .get_receipt()
        .await?;
    if !receipt.status() {
        eyre::bail!("failed to finalize session {session_id}");
    }
    Ok(())
}

fn sign(signer: &PrivateKeySigner, digest: B256) -> eyre::Result<Bytes> {
    let signature = signer
        .sign_hash_sync(&digest)
        .context("while signing the result")?;
    Ok(Bytes::from(signature.as_bytes()))
}
