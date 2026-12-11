// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsVerifier} from "../../src/LeanSphincsVerifier.sol";

/// @notice TEST ONLY. Exposes the verifier's check with any `m1`, to run upstream's vectors, which
///         sign arbitrary 36-byte messages.
contract LeanSphincsVerifierHarness is LeanSphincsVerifier {
    function verifyMessage(bytes calldata key, bytes32 m0, bytes32 m1, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return _verify(key, m0, m1, signature);
    }
}
