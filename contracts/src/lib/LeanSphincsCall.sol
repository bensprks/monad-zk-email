// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

/// @title LeanSphincsCall
/// @notice Checks an account signature against a 32-byte key with `ethereum/lean-sphincs`'s verifier:
///
///           key        keccak256(P || root)                         32 bytes
///           signature  P[18] || root[18] || leanSPHINCS sig[5646]   5,682 bytes
///
///         The key is the hash of the 36-byte public key, so an account stores one word and an email
///         command names the key in 32 bytes; the signature carries the public key. leanSPHINCS signs
///         36 bytes; for a 32-byte hash it signs `hash || 00000000`, so the binding is the hash's.
/// @dev Upstream's `verify` uses memory from offset 0 and ends in `return`, so it cannot be inlined: it
///      is called with `STATICCALL` on a contract that has its code.
library LeanSphincsCall {
    uint256 internal constant SIGNATURE_LENGTH = 5682;
    uint256 internal constant LEAN_SIGNATURE_LENGTH = 5646;

    /// @dev Whether `signature` carries a public key hashing to `key` and a leanSPHINCS signature of
    ///      `m0 || m1[:4]` under it, checked by `target`'s `LeanSphincs.verify`. Accounts pass `m1 = 0`;
    ///      tests pass upstream vectors' `m1`.
    function verify(address target, bytes32 key, bytes32 m0, bytes32 m1, bytes calldata signature)
        internal
        view
        returns (bool ok)
    {
        if (signature.length != SIGNATURE_LENGTH || keccak256(signature[:36]) != key) return false;
        bytes4 selector = LeanSphincs.verify.selector;
        assembly ("memory-safe") {
            let off := signature.offset
            // The 18-byte halves of the public key, left-aligned with their 14 low bytes zero.
            let high := not(sub(shl(112, 1), 1))
            let p := mload(0x40)
            // verify(P, root, m0, m1, sig): selector, five head words, length, then `sig` padded.
            mstore(p, selector)
            mstore(add(p, 0x04), and(calldataload(off), high))
            mstore(add(p, 0x24), and(calldataload(add(off, 18)), high))
            mstore(add(p, 0x44), m0)
            mstore(add(p, 0x64), m1)
            mstore(add(p, 0x84), 0xa0)
            mstore(add(p, 0xa4), LEAN_SIGNATURE_LENGTH)
            // The padding of `sig` (18 bytes) lies in the word written here before the copy.
            mstore(add(p, add(0xc4, 5632)), 0)
            calldatacopy(add(p, 0xc4), add(off, 36), LEAN_SIGNATURE_LENGTH)
            let success := staticcall(gas(), target, p, add(0xc4, 5664), 0x00, 0x20)
            ok := and(success, and(eq(returndatasize(), 0x20), eq(mload(0x00), 1)))
        }
    }
}
