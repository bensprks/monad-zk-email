// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {TargetSumXmss} from "monad-pq-zk/sig/TargetSumXmss.sol";

import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";

/// @notice Exposes the account's signature check, so externally produced signatures over arbitrary
///         messages run through exactly the path a user operation takes.
contract HashSigAccountHarness is HashSigAccount {
    constructor(address entryPoint_, bytes32 key) HashSigAccount(entryPoint_) {
        _setSigner(key);
    }

    function validateSignature(bytes32 message, bytes calldata signature) external returns (uint256) {
        return _validateSignature(message, signature);
    }
}

/// @notice The account's whole life with real `TargetSumXmss` `W16_V32_H14` signatures. The DKIM
///         proof verifier is the mock until the DKIM statement's verifier lands.
contract EndToEndTest is Base {
    /// Signatures from `monad-pq-zk`'s Rust signer (`monad-pq-sig`), a second implementation
    /// with a full height-14 tree, verify in the account and each leaf is accepted once.
    function test_RustSignedVectorsVerifyInAccount() public {
        string memory json = vm.readFile("test/fixtures/xmss-w16-v32-h14.json");
        bytes32 publicKey = vm.parseJsonBytes32(json, ".publicKey");
        assertEq(
            publicKey,
            TargetSumXmss.publicKey(vm.parseJsonBytes32(json, ".seed"), vm.parseJsonBytes32(json, ".root"))
        );
        HashSigAccountHarness account = new HashSigAccountHarness(address(entryPoint), publicKey);

        for (uint256 i = 0; i < 4; ++i) {
            string memory at = string.concat(".signatures[", vm.toString(i), "]");
            uint256 leaf = vm.parseJsonUint(json, string.concat(at, ".leafIndex"));
            bytes32 message = vm.parseJsonBytes32(json, string.concat(at, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(at, ".encoded"));

            (bool valid, uint256 got) = this.verifyEncoded(account.SIG_PARAMS(), publicKey, message, sig);
            assertTrue(valid);
            assertEq(got, leaf);

            assertEq(account.validateSignature(bytes32(uint256(message) ^ 1), sig), 1);
            assertFalse(account.isLeafUsed(1, leaf));
            assertEq(account.validateSignature(message, sig), 0);
            assertTrue(account.isLeafUsed(1, leaf));
            assertEq(account.validateSignature(message, sig), 1);
        }
        assertTrue(account.isLeafUsed(1, (1 << 14) - 1));
    }

    function verifyEncoded(TargetSumXmss.Params p, bytes32 key, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool, uint256)
    {
        return TargetSumXmss.verifyEncoded(p, key, message, sig);
    }

    /// Enrol by email, spend, veto a hostile email, lose the device, recover by email, spend with
    /// the new key, and find the old key refused.
    function test_Lifecycle() public {
        bytes32 deviceA = xmssKey("device-a");
        bytes32 deviceB = xmssKey("device-b");
        bytes32 attacker = xmssKey("attacker");

        // Created with no key; the first key comes by email after the enrolment delay.
        HashSigAccount account = newAccount(bytes32(0), "e2e");
        vm.deal(address(account), 1 ether);
        submit(email(account, deviceA));
        vm.warp(vm.getBlockTimestamp() + module.ENROL_DELAY());
        module.execute(address(account));
        assertEq(account.signerKey(), deviceA);
        assertEq(account.keyEpoch(), 1);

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
        assertEq(account.keyEpoch(), 2);

        userOp(account, deviceB, abi.encodeCall(HashSigAccount.execute, (address(0xB0B), 1 ether / 4, "")));
        assertEq(address(0xB0B).balance, 1 ether / 2);

        // Device A's signatures no longer authorize anything, even on unused leaves.
        PackedUserOperation memory op =
            signedOp(account, deviceA, abi.encodeCall(HashSigAccount.execute, (address(0xB0B), 1, "")), 9);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }
}
