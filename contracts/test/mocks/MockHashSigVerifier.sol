// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IHashSigVerifier} from "../../src/interfaces/IHashSigVerifier.sol";

/// @notice TEST ONLY. Stands in for the WOTS+C/XMSS verifier: a "signature" is
///         `abi.encode(leaf, keccak256(abi.encode(publicKey, message, leaf)))`. Not a signature scheme.
contract MockHashSigVerifier is IHashSigVerifier {
    uint256 public constant HEIGHT = 20;

    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
        external
        pure
        returns (uint256 leafIndex)
    {
        if (signature.length != 64) revert InvalidSignature();
        bytes32 tag;
        (leafIndex, tag) = abi.decode(signature, (uint256, bytes32));
        if (leafIndex >> HEIGHT != 0) revert InvalidSignature();
        if (tag != keccak256(abi.encode(publicKey, message, leafIndex))) revert InvalidSignature();
    }

    function treeHeight() external pure returns (uint256) {
        return HEIGHT;
    }

    function sign(bytes32 publicKey, bytes32 message, uint256 leafIndex)
        external
        pure
        returns (bytes memory)
    {
        return abi.encode(leafIndex, keccak256(abi.encode(publicKey, message, leafIndex)));
    }
}
