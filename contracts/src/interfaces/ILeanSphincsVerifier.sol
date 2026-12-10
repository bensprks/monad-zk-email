// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title ILeanSphincsVerifier
/// @notice The verifier `HashSigAccount` calls: the ABI of `ethereum/lean-sphincs`'s reference
///         `LeanSphincs` contract (`evm/src/LeanSphincs.sol`).
/// @dev The public key is `P || root`, 18 bytes each, passed left-aligned in their words with the 14
///      low bytes zero. The message is 36 bytes: `m0` its first 32, `m1` its last 4, left-aligned with
///      the 28 low bytes zero. `sig` is exactly 5,646 bytes. Returns false for any invalid input;
///      never returns true for one.
interface ILeanSphincsVerifier {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig)
        external
        pure
        returns (bool);
}
