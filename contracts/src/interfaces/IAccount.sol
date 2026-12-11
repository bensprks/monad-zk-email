// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// ERC-4337 types come from OpenZeppelin Contracts; re-exported for this repository's imports.
import {IAccount, PackedUserOperation} from "openzeppelin/interfaces/IERC4337.sol";

/// @notice What a recovery module needs from the account it recovers.
interface IRecoverableAccount {
    /// @notice The current key commitment (`HashSigAccount.keyOf`); zero before the first key.
    function signerKey() external view returns (bytes32);

    function recoveryModule() external view returns (address);

    /// @notice Advances on every module change, so a module can drop state from an earlier epoch.
    function moduleEpoch() external view returns (uint64);

    /// @notice Replaces the key. Only the account's current recovery module.
    function setSignerFromModule(bytes32 newKey) external;
}
