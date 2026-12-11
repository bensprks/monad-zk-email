// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice TEST ONLY. Keys and "signatures" for `MockLeanSphincsVerifier`, in the account's encoding:
///         public key `P || root` (18 + 18 bytes), account signature
///         `address(0) || uint16(36) || P || root || sig` (5,704 bytes).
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

    /// @notice The account signature of `message` that the mock accepts.
    function sign(bytes32 P, bytes32 root, bytes32 message) internal pure returns (bytes memory) {
        bytes32 tag = keccak256(abi.encode(P, root, message, bytes32(0)));
        return abi.encodePacked(bytes20(0), uint16(36), bytes18(P), bytes18(root), tag, new bytes(5646 - 32));
    }
}
