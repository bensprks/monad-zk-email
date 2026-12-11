// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "openzeppelin/interfaces/IERC4337.sol";
import {Paymaster} from "openzeppelin/account/paymaster/Paymaster.sol";

/// @notice TEST ONLY. OpenZeppelin's `Paymaster` on the canonical EntryPoint v0.9, sponsoring every
///         user operation of one account.
contract SponsorPaymaster is Paymaster {
    address public immutable sponsored;

    constructor(address sponsored_) {
        sponsored = sponsored_;
    }

    function deposit() external payable {
        _deposit(msg.value);
    }

    function _validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32, uint256)
        internal
        view
        override
        returns (bytes memory context, uint256 validationData)
    {
        return ("", userOp.sender == sponsored ? 0 : 1);
    }
}
