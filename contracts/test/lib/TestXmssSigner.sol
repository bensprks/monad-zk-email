// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {TestXmss} from "./TestXmss.sol";

/// @notice TEST ONLY. `TestXmss` as a contract, so off-chain tooling (`scripts/gas_bench.py`) can
///         produce real `W16_V32_H14` signatures with `cast`. Keys are derived from public labels.
contract TestXmssSigner {
    mapping(bytes32 label => TestXmss.Key) internal _keys;
    mapping(bytes32 publicKey => bytes32 label) internal _labels;

    function generate(string calldata label, uint256 leaves) external returns (bytes32 publicKey) {
        bytes32 id = keccak256(bytes(label));
        publicKey = TestXmss.generate(_keys[id], label, leaves);
        _labels[publicKey] = id;
    }

    function sign(bytes32 publicKey, uint256 leaf, bytes32 message) external view returns (bytes memory) {
        return TestXmss.sign(_keys[_labels[publicKey]], leaf, message);
    }
}
