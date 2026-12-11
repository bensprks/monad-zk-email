// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "openzeppelin/interfaces/IERC7913.sol";

/// @notice TEST ONLY. Stands in for `LeanSphincsVerifier` with the same key and signature framing:
///         key `keccak256(P || root)`, signature `P || root || sig` (5,682 bytes), where `sig` starts
///         with `keccak256(abi.encode(P, root, hash, 0))` (`MockSig`). Not a signature scheme.
contract MockLeanSphincsVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        pure
        returns (bytes4)
    {
        if (key.length != 32 || signature.length != 5682) return 0xffffffff;
        if (keccak256(signature[:36]) != bytes32(key)) return 0xffffffff;
        bytes32 P = bytes32(bytes18(signature[:18]));
        bytes32 root = bytes32(bytes18(signature[18:36]));
        bool ok = bytes32(signature[36:68]) == keccak256(abi.encode(P, root, hash, bytes32(0)));
        return ok ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }
}
