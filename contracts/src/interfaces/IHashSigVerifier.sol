// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IHashSigVerifier
/// @notice Stateless verifier for a stateful hash-based signature scheme (WOTS+C one-time
///         signatures under an XMSS Merkle tree, Keccak-256 throughout).
/// @dev Placeholder for the interface that `monad-pq-zk`'s `src/sig/` will expose. Until that lands,
///      the account and its tests use this shape:
///      - `publicKey` is a 32-byte Keccak-256 commitment to the full public key (Merkle root and
///        public parameters). Anything else the verifier needs travels in `signature` and is bound
///        by that commitment.
///      - The verifier never touches storage. It returns the one-time leaf the signature used, and
///        the caller is responsible for refusing a leaf it has seen before.
///      - The leaf index is bound by the authentication path, so a signer cannot present one
///        signature under two indices.
interface IHashSigVerifier {
    /// @notice Raised when `signature` is malformed, non-canonical, or does not verify.
    error InvalidSignature();

    /// @notice Verifies `signature` on `message` under `publicKey`.
    /// @return leafIndex The one-time leaf used, `< 2**treeHeight()`.
    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
        external
        view
        returns (uint256 leafIndex);

    /// @notice Height of the XMSS tree; a key signs at most `2**treeHeight()` messages.
    function treeHeight() external view returns (uint256);
}
