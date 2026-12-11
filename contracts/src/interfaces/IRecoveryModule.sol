// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice What an account needs from a recovery module it enables or removes.
interface IRecoveryModule {
    /// @notice Whether `account` is configured for its current module epoch, i.e. the module can
    ///         recover it. Accounts refuse to enable a module that is not.
    function isConfigured(address account) external view returns (bool);

    /// @notice Drops the caller's pending key change and invalidates emails written for it.
    function onModuleRemoved() external;
}
