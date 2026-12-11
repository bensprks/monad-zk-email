// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ILeanSphincsVerifier} from "../../src/interfaces/ILeanSphincsVerifier.sol";

/// @notice TEST ONLY. Stands in for `LeanSphincs` in tests of account and recovery logic: a
///         "signature" is 5,646 bytes beginning with `keccak256(abi.encode(P, root, m0, m1))`. Not a
///         signature scheme. Real signatures are tested against the real verifier.
contract MockLeanSphincsVerifier is ILeanSphincsVerifier {
    uint256 internal constant LOW_14 = (1 << 112) - 1;
    uint256 internal constant LOW_28 = (1 << 224) - 1;

    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        if (sig.length != 5646) return false;
        if (uint256(P) & LOW_14 != 0 || uint256(root) & LOW_14 != 0 || uint256(m1) & LOW_28 != 0) {
            return false;
        }
        return bytes32(sig[:32]) == tag(P, root, m0, m1);
    }

    function tag(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1) public pure returns (bytes32) {
        return keccak256(abi.encode(P, root, m0, m1));
    }
}
