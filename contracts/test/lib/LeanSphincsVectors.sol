// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @notice Signatures by `ethereum/lean-sphincs`'s Python reference signer, copied from its pinned
///         tests by `scripts/lean_sphincs_vectors.py` (CI checks the copy).
library LeanSphincsVectors {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant PATH = "test/fixtures/lean-sphincs-vectors.json";
    uint256 internal constant COUNT = 4;

    struct Vector {
        bytes32 P;
        bytes32 root;
        bytes32 m0;
        bytes32 m1;
        bytes sig;
    }

    function load(uint256 i) internal view returns (Vector memory v) {
        string memory json = vm.readFile(PATH);
        string memory entry = string.concat(".vectors[", vm.toString(i), "]");
        v.P = vm.parseJsonBytes32(json, string.concat(entry, ".P"));
        v.root = vm.parseJsonBytes32(json, string.concat(entry, ".root"));
        v.m0 = vm.parseJsonBytes32(json, string.concat(entry, ".m0"));
        v.m1 = vm.parseJsonBytes32(json, string.concat(entry, ".m1"));
        v.sig = vm.parseJsonBytes(json, string.concat(entry, ".sig"));
    }

    /// @notice The account's key commitment: `keccak256(P || root)` over the 36-byte public key.
    function key(Vector memory v) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes18(v.P), bytes18(v.root)));
    }

    /// @notice The 36-byte public key `P || root`.
    function publicKey(Vector memory v) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes18(v.P), bytes18(v.root));
    }

    /// @notice An account signature with the built-in scheme: `address(0) || uint16(36) || P || root || sig`.
    function accountSignature(Vector memory v) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes20(0), uint16(36), bytes18(v.P), bytes18(v.root), v.sig);
    }
}
