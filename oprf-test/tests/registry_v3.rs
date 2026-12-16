//! `OprfKeyRegistryV3` on anvil.

use taceo_oprf::{anvil, types::chain::v3::IOprfKeyRegistryV3};
use taceo_oprf_test::setup::{DeploySetup, TestSetup};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_initializes_the_registry_as_v3() -> eyre::Result<()> {
    let setup = TestSetup::new(DeploySetup::TwoThree).await?;
    anvil::v3::upgrade_oprf_key_registry(setup.provider.clone(), setup.oprf_key_registry).await?;

    let registry = IOprfKeyRegistryV3::new(setup.oprf_key_registry, setup.provider.clone());
    assert_eq!(registry.nextSessionId().call().await?, 1);
    Ok(())
}
