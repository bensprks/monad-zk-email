// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {HashSigAccount} from "./HashSigAccount.sol";

/// @title HashSigAccountFactory
/// @notice Deploys `HashSigAccount` minimal proxies (ERC-1167) at counterfactual addresses.
/// @dev The CREATE2 salt commits to every initialization argument, so nobody can deploy an
///      account at a user's counterfactual address with a different key or recovery setup.
contract HashSigAccountFactory {
    HashSigAccount public immutable implementation;

    event AccountCreated(address indexed account, bytes32 key, address module);

    constructor(HashSigAccount implementation_) {
        implementation = implementation_;
    }

    function createAccount(bytes32 key, address module, bytes calldata moduleInit, bytes32 salt)
        external
        returns (HashSigAccount account)
    {
        address predicted = getAddress(key, module, moduleInit, salt);
        if (predicted.code.length != 0) return HashSigAccount(payable(predicted));
        bytes32 fullSalt = _salt(key, module, moduleInit, salt);
        bytes memory code = _cloneCode();
        address deployed;
        assembly ("memory-safe") {
            deployed := create2(0, add(code, 0x20), mload(code), fullSalt)
        }
        account = HashSigAccount(payable(deployed));
        // The preceding CREATE2 runs only the fixed ERC-1167 initcode.
        // forge-lint: disable-next-line(reentrancy-events)
        emit AccountCreated(deployed, key, module);
        account.initialize(key, module, moduleInit);
    }

    function getAddress(bytes32 key, address module, bytes calldata moduleInit, bytes32 salt)
        public
        view
        returns (address)
    {
        bytes32 h = keccak256(
            abi.encodePacked(
                bytes1(0xff), address(this), _salt(key, module, moduleInit, salt), keccak256(_cloneCode())
            )
        );
        return address(uint160(uint256(h)));
    }

    function _salt(bytes32 key, address module, bytes calldata moduleInit, bytes32 salt)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(key, module, keccak256(moduleInit), salt));
    }

    function _cloneCode() private view returns (bytes memory) {
        return abi.encodePacked(
            hex"3d602d80600a3d3981f3363d3d373d3d3d363d73",
            address(implementation),
            hex"5af43d82803e903d91602b57fd5bf3"
        );
    }
}
