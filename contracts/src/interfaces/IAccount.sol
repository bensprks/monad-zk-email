// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice ERC-4337 user operation as passed to accounts by EntryPoint v0.7 and v0.8.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @notice ERC-4337 account validation entry point.
interface IAccount {
    /// @return validationData 0 on success, 1 (`SIG_VALIDATION_FAILED`) on a bad signature.
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData);
}

/// @notice What an email recovery module needs from the account it serves.
interface IRecoverableAccount {
    function signerKey() external view returns (bytes32);
    function recoveryModule() external view returns (address);
    /// @notice Advances on every change of `recoveryModule`, including re-setting the same module.
    function moduleEpoch() external view returns (uint64);
    function setSignerFromModule(bytes32 newKey) external;
}
