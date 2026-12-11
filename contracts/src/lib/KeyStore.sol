// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title KeyStore
/// @notice Stores an RSA-2048 modulus as the code of a data contract and reads it back.
/// @dev Reading 256 bytes this way costs one cold account access plus `EXTCODECOPY`, instead of
///      eight cold `SLOAD`s. The data contract's code is `0x00 || modulus`; the leading `STOP` makes
///      it inert if called.
library KeyStore {
    /// @notice Byte length of an RSA-2048 modulus.
    uint256 internal constant MODULUS_BYTES = 256;

    error KeyStoreWriteFailed();
    error BadModulusLength();

    /// @notice Deploys a data contract holding `modulus` (exactly `MODULUS_BYTES` long).
    function write(bytes memory modulus) internal returns (address pointer) {
        // The initcode below returns exactly MODULUS_BYTES + 1 bytes of code.
        if (modulus.length != MODULUS_BYTES) revert BadModulusLength();
        // Initcode: PUSH2 (n+1) DUP1 PUSH1 0x0a RETURNDATASIZE CODECOPY RETURNDATASIZE RETURN, then 0x00.
        bytes memory initcode = abi.encodePacked(hex"61010180600a3d393df3", hex"00", modulus);
        assembly ("memory-safe") {
            pointer := create(0, add(initcode, 0x20), mload(initcode))
        }
        if (pointer == address(0)) revert KeyStoreWriteFailed();
    }

    /// @notice Reads the modulus held by `pointer`.
    function read(address pointer) internal view returns (bytes memory modulus) {
        modulus = new bytes(MODULUS_BYTES);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(modulus, 0x20), 1, 256)
        }
    }
}
