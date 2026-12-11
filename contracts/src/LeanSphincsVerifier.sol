// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IERC7913SignatureVerifier} from "openzeppelin/interfaces/IERC7913.sol";

import {LeanSphincsCall} from "./lib/LeanSphincsCall.sol";

/// @title LeanSphincsVerifier
/// @notice ERC-7913 signature verifier for leanSPHINCS (`ethereum/lean-sphincs`): the key is the
///         36-byte public key `P || root`, the signature the 5,646-byte leanSPHINCS signature of
///         `hash || 00000000`. For ERC-7913 accounts such as OpenZeppelin's `SignerERC7913`, and for
///         `HashSigAccount` keys that name a verifier. `HashSigAccount`'s default key needs none: it
///         inherits the same check.
contract LeanSphincsVerifier is IERC7913SignatureVerifier, LeanSphincs {
    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        return LeanSphincsCall.verify(address(this), key, hash, 0, signature)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}
