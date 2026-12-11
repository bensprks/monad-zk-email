// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";

import {HashSigAccount} from "../../src/HashSigAccount.sol";

/// @notice TEST ONLY. Exposes the account's signature check with any `m1`, to run upstream's vectors,
///         which sign arbitrary 36-byte messages, through the account's own framing.
contract AccountSignatureHarness is HashSigAccount {
    constructor() HashSigAccount(IEntryPoint(address(1)), address(0)) {}

    function check(bytes32 key, bytes32 m0, bytes32 m1, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return _checkSignature(key, m0, m1, signature);
    }
}
