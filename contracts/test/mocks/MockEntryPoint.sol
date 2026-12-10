// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IAccount, PackedUserOperation} from "../../src/interfaces/IAccount.sol";

/// @notice TEST ONLY. The part of an ERC-4337 EntryPoint an account sees: validate, then execute.
///         No deposits, paymasters, nonces or gas accounting.
contract MockEntryPoint {
    error ValidationFailed(uint256 validationData);
    error ExecutionFailed(bytes reason);

    receive() external payable {}

    function handleOp(PackedUserOperation calldata op) external {
        bytes32 opHash = getUserOpHash(op);
        uint256 v = IAccount(op.sender).validateUserOp(op, opHash, 0);
        if (v != 0) revert ValidationFailed(v);
        (bool ok, bytes memory ret) = op.sender.call(op.callData);
        if (!ok) revert ExecutionFailed(ret);
    }

    function getUserOpHash(PackedUserOperation calldata op) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData),
                address(this),
                block.chainid
            )
        );
    }
}
