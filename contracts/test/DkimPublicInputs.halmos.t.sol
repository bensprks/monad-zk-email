// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimPublicInputs} from "../src/lib/DkimPublicInputs.sol";
import {DkimPublicInputsRef} from "./reference/DkimPublicInputsRef.sol";

/// @notice Halmos: the word-aligned `writeModulus` equals the bit-level reference for every 2048-bit
///         input, including limbs 185 and 186 at the top of the modulus. Run with
///         `halmos --contract DkimPublicInputsSymbolicTest`.
contract DkimPublicInputsSymbolicTest {
    function check_writeModulusMatchesReference(
        bytes32 w0,
        bytes32 w1,
        bytes32 w2,
        bytes32 w3,
        bytes32 w4,
        bytes32 w5,
        bytes32 w6,
        bytes32 w7
    ) public pure {
        bytes memory m = abi.encodePacked(w0, w1, w2, w3, w4, w5, w6, w7);
        uint32[] memory got = new uint32[](DkimPublicInputs.MODULUS_LIMBS);
        DkimPublicInputs.writeModulus(got, 0, m);
        uint32[] memory want = DkimPublicInputsRef.modulusLimbs(m);
        for (uint256 i = 0; i < DkimPublicInputs.MODULUS_LIMBS; ++i) {
            assert(got[i] == want[i]);
        }
    }

    function check_writeHash16MatchesReference(bytes32 h) public pure {
        uint32[] memory got = new uint32[](16);
        DkimPublicInputs.writeHash16(got, 0, h);
        uint32[] memory want = DkimPublicInputsRef.hash16(h);
        for (uint256 i = 0; i < 16; ++i) {
            assert(got[i] == want[i]);
        }
    }
}
