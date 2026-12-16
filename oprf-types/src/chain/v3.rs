//! The interface of `OprfKeyRegistryV3`, the registry of the key generation without on-chain
//! verification.

use alloy::primitives::FixedBytes;

/// `type(IOprfKeyRegistryV3).interfaceId`, which the registry reports through ERC165.
pub const INTERFACE_ID: FixedBytes<4> =
    erc165_interface_id(IOprfKeyRegistryV3::IOprfKeyRegistryV3Calls::SELECTORS);

// A `while` loop over an index, because iterators and `for` cannot be used in a `const fn`.
const fn erc165_interface_id(selectors: &[[u8; 4]]) -> FixedBytes<4> {
    let mut id = 0;
    let mut index = 0;
    while index < selectors.len() {
        id ^= u32::from_be_bytes(selectors[index]);
        index += 1;
    }
    FixedBytes(id.to_be_bytes())
}

alloy::sol!(
    /// `IOprfKeyRegistryV3.sol` of the registry.
    ///
    /// It declares every function, because [`INTERFACE_ID`] is derived from all selectors. Only
    /// the functions that are called from Rust carry their `NatSpec` and their return types.
    #[sol(rpc)]
    interface IOprfKeyRegistryV3 {
        /// @notice A point of the `BabyJubJub` curve in affine coordinates (`BabyJubJub.Affine`).
        struct Affine {
            uint256 x;
            uint256 y;
        }

        /// @notice The result of a session, signed by every participant as EIP-712 typed data.
        /// @param sessionId The session the result belongs to.
        /// @param oprfKeyId The OPRF key of the session.
        /// @param oprfPublicKey The OPRF public key. For a reshare this is the registered key.
        /// @param transcriptHash The hash over the session context and the round 1 messages of all producers.
        struct Result {
            uint32 sessionId;
            uint160 oprfKeyId;
            Affine oprfPublicKey;
            bytes32 transcriptHash;
        }

        /// @notice The id the next session gets. Session ids are unique across all keys and never reset.
        function nextSessionId() external view returns (uint32);

        /// @notice Returns the registered peer addresses, indexed by party id.
        function getPeerAddresses() external view returns (address[] memory);

        /// @notice The threshold of the setup.
        function threshold() external view returns (uint16);

        // The functions below are declared for `INTERFACE_ID` only, which depends on their names and
        // parameter types. Add the NatSpec and the return type when Rust starts to call one.
        function registerOprfPeers(address[] calldata peerAddresses) external;
        function addKeyGenAdmin(address admin) external;
        function revokeKeyGenAdmin(address admin) external;
        function pause() external;
        function unpause() external;
        function paused() external view;
        function initKeyGen(uint160 oprfKeyId) external;
        function initReshare(uint160 oprfKeyId) external;
        function initReshare(uint160 oprfKeyId, uint64 producers) external;
        function abort(uint32 sessionId) external;
        function deleteKey(uint160 oprfKeyId) external;
        function finalize(Result calldata result, bytes[] calldata signatures) external;
        function getSession(uint32 sessionId) external view;
        function getActiveSessions() external view;
        function getOprfPublicKey(uint160 oprfKeyId) external view;
        function getOprfPublicKeyAndEpoch(uint160 oprfKeyId) external view;
        function deletedKeyCount() external view;
        function getDeletedKeyIds(uint256 from, uint256 to) external view;
        function getPartyIdForParticipant(address participant) external view;
        function isContractReady() external view;
        function keygenAdmins(address admin) external view;
        function amountKeygenAdmins() external view;
        function numPeers() external view;
    }
);
