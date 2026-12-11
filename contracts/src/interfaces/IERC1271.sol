// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice ERC-1271: contracts that can sign.
interface IERC1271 {
    /// @return `0x1626ba7e` if `signature` is the contract's signature of `hash`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
