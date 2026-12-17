//! The interface of `OprfKeyRegistryV3`, the registry of the key generation without on-chain
//! verification.

use alloy::{
    primitives::{Address, ChainId, FixedBytes, U256},
    sol_types::Eip712Domain,
};

alloy::sol!(
    /// `IOprfKeyRegistryV3.sol` of the registry.
    ///
    /// It declares every function, because [`INTERFACE_ID`] is derived from all selectors. Only
    /// the functions that are called from Rust carry their `NatSpec` and their return types.
    #[sol(rpc)]
    interface IOprfKeyRegistryV3 {
        /// @notice The state of a session. A session ends exactly once, either registered or aborted.
        enum SessionStatus {
            NONE,
            ACTIVE,
            REGISTERED,
            ABORTED
        }

        /// @notice Whether a session generates a new key or reshares an existing one.
        enum SessionKind {
            KEY_GEN,
            RESHARE
        }

        /// @notice A key generation or reshare run. Fits one storage slot. A session stays stored after it ends, so its
        /// status tells the nodes whether it was registered or aborted.
        /// @param oprfKeyId The OPRF key the session belongs to.
        /// @param producers Bitmask of the party ids that contribute: bit `i` is set iff party `i` is a producer.
        /// A key generation sets the bits of all parties. The registry supports at most 64 parties.
        /// @param kind Key generation or reshare.
        /// @param status The status of the session.
        struct Session {
            uint160 oprfKeyId;
            uint64 producers;
            SessionKind kind;
            SessionStatus status;
        }

        /// @notice A point of the `BabyJubJub` curve in affine coordinates (`BabyJubJub.Affine`).
        struct Affine {
            uint256 x;
            uint256 y;
        }

        /// @notice The result of a session, signed by every participant as EIP-712 typed data.
        /// @dev The domain is `EIP712Domain(uint256 chainId,address verifyingContract)` with the chain id and the
        /// address of the registry, without a name and a version. The signed type is
        /// `Result(uint32 sessionId,uint160 oprfKeyId,Affine oprfPublicKey,bytes32 transcriptHash)` with
        /// `Affine(uint256 x,uint256 y)`.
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

        /// @notice Starts a key generation for a new OPRF key id with all parties as producers.
        /// @param oprfKeyId The OPRF key id. Must be non-zero, unused and not deleted.
        /// @return sessionId The id of the new session.
        function initKeyGen(uint160 oprfKeyId) external returns (uint32 sessionId);

        /// @notice Ends an active session without a result by setting it to `ABORTED`. The key id can be started again
        /// with a new session.
        /// @param sessionId The active session to abort.
        function abort(uint32 sessionId) external;

        /// @notice Registers the result of an active session. The signatures are the authorization, so anyone who holds
        /// them can call this. A key generation registers the public key of the result. A reshare keeps the key, so its
        /// result must carry the registered one. Sets the epoch of the key to the session id and sets the session to
        /// `REGISTERED`.
        /// @param result The result of the session.
        /// @param signatures One EIP-712 signature over `result` per registered participant, in party id order.
        function finalize(Result calldata result, bytes[] calldata signatures) external;

        /// @notice Returns a session, including one that has ended.
        /// @param sessionId The session id.
        /// @return The session. Its status is `NONE` for an id that was never used.
        function getSession(uint32 sessionId) external view returns (Session memory);

        /// @notice Returns all active sessions. Only key-gen admins start sessions and a key has at most one active
        /// session, so the set stays small.
        /// @return sessionIds The ids of the active sessions, in no particular order.
        /// @return sessions The sessions, in the order of `sessionIds`.
        function getActiveSessions() external view returns (uint32[] memory sessionIds, Session[] memory sessions);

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
        function initReshare(uint160 oprfKeyId) external;
        function initReshare(uint160 oprfKeyId, uint64 producers) external;
        function deleteKey(uint160 oprfKeyId) external;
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

/// `type(IOprfKeyRegistryV3).interfaceId`, which the registry reports through ERC165.
pub const INTERFACE_ID: FixedBytes<4> =
    erc165_interface_id(IOprfKeyRegistryV3::IOprfKeyRegistryV3Calls::SELECTORS);

/// The EIP-712 domain of the registry at `registry` on the chain `chain_id`. The participants of
/// a session sign its [`IOprfKeyRegistryV3::Result`] under this domain.
///
/// The domain consists of the chain id and the verifying contract only, as the registry hashes it
/// into its domain separator:
/// - No version: a version only has an effect when it changes, and a change invalidates every
///   signature made before it. A result that was signed before an upgrade of the registry has to
///   be accepted after it.
/// - No name: a name tells apart applications that could otherwise share a domain. The chain id
///   and the address of the registry already identify exactly one contract.
#[must_use]
pub fn eip712_domain(chain_id: ChainId, registry: Address) -> Eip712Domain {
    Eip712Domain::new(None, None, Some(U256::from(chain_id)), Some(registry), None)
}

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
