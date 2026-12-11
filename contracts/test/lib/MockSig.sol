// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice TEST ONLY. Keys and "signatures" for `MockLeanSphincsVerifier`, in the account's encoding:
///         public key `P || root` (18 + 18 bytes), account signature `P || root || sig` (5,682 bytes).
library MockSig {
    uint256 internal constant HIGH_18 = ~uint256((1 << 112) - 1);

    /// @notice A stand-in public key for `label`.
    function publicKey(string memory label) internal pure returns (bytes32 P, bytes32 root) {
        P = bytes32(uint256(keccak256(abi.encode("P", label))) & HIGH_18);
        root = bytes32(uint256(keccak256(abi.encode("root", label))) & HIGH_18);
    }

    /// @notice `keccak256(P || root)` over the 36 key bytes: what the account stores.
    function commitment(bytes32 P, bytes32 root) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes18(P), bytes18(root)));
    }

    /// @notice The account signature of `message` (a user operation hash) that the mock accepts.
    function sign(bytes32 P, bytes32 root, bytes32 message) internal pure returns (bytes memory) {
        return signTagged(P, root, message, bytes32(0));
    }

    /// @notice As `sign`, for the message `m0 || m1[:4]` (`m1` one of `HashSigAccount.TAG_*`).
    function signTagged(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 tag = keccak256(abi.encode(P, root, m0, m1));
        return bytes.concat(bytes18(P), bytes18(root), tag, new bytes(5646 - 32));
    }
}
