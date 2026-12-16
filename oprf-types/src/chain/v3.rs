//! The interface of `OprfKeyRegistryV3`, the registry of the key generation without on-chain
//! verification.

alloy::sol!(
    /// The parts of `IOprfKeyRegistryV3.sol` of the registry that are called from Rust.
    #[sol(rpc)]
    interface IOprfKeyRegistryV3 {
        /// @notice The id the next session gets. Session ids are unique across all keys and never reset.
        function nextSessionId() external view returns (uint32);

        /// @notice Returns the registered peer addresses, indexed by party id.
        function getPeerAddresses() external view returns (address[] memory);

        /// @notice The threshold of the setup.
        function threshold() external view returns (uint16);
    }
);
