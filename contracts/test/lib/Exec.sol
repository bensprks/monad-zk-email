// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC7821} from "openzeppelin/account/extensions/draft-ERC7821.sol";
import {Execution} from "openzeppelin/interfaces/draft-IERC7579.sol";

/// @notice Account call data for ERC-7821 batches (`HashSigAccount.execute(mode, executionData)`).
library Exec {
    /// @notice Call type batch (0x01), revert on failure (0x00), no mode selector or payload.
    bytes32 internal constant MODE_BATCH = bytes32(uint256(0x01) << 248);

    function batch(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(ERC7821.execute, (MODE_BATCH, abi.encode(calls)));
    }

    function one(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(target, value, data);
        return batch(calls);
    }
}
