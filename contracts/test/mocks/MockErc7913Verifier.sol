// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "openzeppelin/interfaces/IERC7913.sol";

/// @notice TEST ONLY. Stands in for another signature scheme behind ERC-7913: a "signature" of `hash`
///         under `key` is `keccak256(abi.encode(key, hash))`. Not a signature scheme.
contract MockErc7913Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        pure
        returns (bytes4)
    {
        return signature.length == 32 && bytes32(signature) == keccak256(abi.encode(key, hash))
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    /// @notice An account signature of `hash` under `key` through `verifier`.
    function sign(address verifier, bytes memory key, bytes32 hash) external pure returns (bytes memory) {
        return abi.encodePacked(verifier, uint16(key.length), key, keccak256(abi.encode(key, hash)));
    }
}
