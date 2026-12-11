// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";

/// @notice The account's whole life through the EntryPoint and the recovery module. Signatures are
///         the mock leanSPHINCS verifier's and the DKIM proof verifier is the mock; real leanSPHINCS
///         signatures through the account's own verification code are in `HashSigAccount.t.sol`.
contract EndToEndTest is Base {
    /// Enrol by email, spend, veto a hostile email, lose the device, recover by email, spend with
    /// the new key, and find the old key refused.
    function test_Lifecycle() public {
        bytes32 deviceA = pqKey("device-a");
        bytes32 deviceB = pqKey("device-b");
        bytes32 attacker = pqKey("attacker");

        // Created with no key; the first key comes by email after the enrolment delay.
        HashSigAccount account = newAccount(bytes32(0), "e2e");
        vm.deal(address(account), 1 ether);
        submit(email(account, deviceA));
        vm.warp(vm.getBlockTimestamp() + module.ENROL_DELAY());
        module.execute(address(account));
        assertEq(account.signerKey(), deviceA);

        // Everyday use.
        exec(account, deviceA, address(0xB0B), "");
        userOp(account, deviceA, abi.encodeCall(HashSigAccount.execute, (address(0xB0B), 1 ether / 4, "")));
        assertEq(address(0xB0B).balance, 1 ether / 4);

        // Someone with access to the mailbox tries to take over; the device vetoes.
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        submit(email(account, attacker));
        exec(account, deviceA, address(module), abi.encodeCall(EmailRecoveryModule.veto, ()));
        assertEq(module.pendingOf(address(account)).newKey, bytes32(0));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));

        // Device A is lost. The owner recovers to device B by email.
        vm.warp(vm.getBlockTimestamp() + 1 days);
        submit(email(account, deviceB));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), deviceB);

        userOp(account, deviceB, abi.encodeCall(HashSigAccount.execute, (address(0xB0B), 1 ether / 4, "")));
        assertEq(address(0xB0B).balance, 1 ether / 2);

        // Device A's signatures no longer authorize anything.
        PackedUserOperation memory op =
            signedOp(account, deviceA, abi.encodeCall(HashSigAccount.execute, (address(0xB0B), 1, "")));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }
}
