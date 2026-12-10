// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice Hook an account calls on the recovery module it removes or replaces.
interface IRecoveryModule {
    /// @notice Drops the caller's pending key change and invalidates emails written for it.
    function onModuleRemoved() external;
}
