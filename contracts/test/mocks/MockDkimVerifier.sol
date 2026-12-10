// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IDkimEmailVerifier} from "../../src/interfaces/IDkimEmailVerifier.sol";
import {DkimPublicInputs} from "../../src/lib/DkimPublicInputs.sol";

/// @notice TEST ONLY. Stands in for the DKIM email STARK verifier: a "proof" is the Keccak-256 hash
///         of the packed public inputs, so a test passes only if the module builds exactly the
///         public inputs the test expects. Proves nothing about any email.
contract MockDkimVerifier is IDkimEmailVerifier {
    bytes32 public layout = DkimPublicInputs.LAYOUT_ID;

    function verify(uint32[] calldata publicInputs, bytes calldata proof) external pure {
        if (publicInputs.length != DkimPublicInputs.COUNT) revert InvalidProof();
        if (proof.length != 32 || bytes32(proof) != keccak256(abi.encodePacked(publicInputs))) {
            revert InvalidProof();
        }
    }

    function configHash() external pure returns (bytes32) {
        return keccak256("mock-dkim-verifier");
    }

    function publicInputLayout() external pure returns (bytes32) {
        return DkimPublicInputs.LAYOUT_ID;
    }

    function proofFor(uint32[] calldata publicInputs) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(publicInputs)));
    }
}
