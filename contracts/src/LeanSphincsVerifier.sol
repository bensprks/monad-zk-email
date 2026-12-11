// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IERC7913SignatureVerifier} from "openzeppelin/interfaces/IERC7913.sol";

import {LeanSphincsCall} from "./lib/LeanSphincsCall.sol";

/// @title LeanSphincsVerifier
/// @notice ERC-7913 signature verifier for leanSPHINCS (`ethereum/lean-sphincs`), so that other
///         accounts, for example OpenZeppelin's `SignerERC7913`, can use a leanSPHINCS key. The key is
///         `keccak256(P || root)` and the signature `P || root || sig`, as in `LeanSphincsCall`.
///         `HashSigAccount` does not need it: it inherits the same check.
contract LeanSphincsVerifier is IERC7913SignatureVerifier, LeanSphincs {
    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        return _verify(key, hash, 0, signature)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    function _verify(bytes calldata key, bytes32 m0, bytes32 m1, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        // casting to 'bytes32' is safe because `key` is exactly 32 bytes
        // forge-lint: disable-next-line(unsafe-typecast)
        return key.length == 32 && LeanSphincsCall.verify(address(this), bytes32(key), m0, m1, signature);
    }
}
