// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {HashSigAccount} from "../../src/HashSigAccount.sol";
import {ILeanSphincsVerifier} from "../../src/interfaces/ILeanSphincsVerifier.sol";

/// @notice Exposes the account's signature check with a raw `m1`, so upstream leanSPHINCS vectors
///         (whose 36-byte messages do not end in four zero bytes) run through exactly the packing and
///         call a user operation takes.
contract HashSigAccountHarness is HashSigAccount {
    constructor(address entryPoint_, ILeanSphincsVerifier verifier_, bytes32 key)
        HashSigAccount(entryPoint_, verifier_)
    {
        _setSigner(key);
    }

    function validateSignature(bytes32 m0, bytes32 m1, bytes calldata signature)
        external
        view
        returns (uint256)
    {
        return _validateSignature(m0, m1, signature);
    }
}
