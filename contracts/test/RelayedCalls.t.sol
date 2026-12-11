// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {Base} from "./Base.t.sol";

contract Reverter {
    error Nope();

    fallback() external payable {
        revert Nope();
    }
}

/// @notice `executeWithSig`, `cancelNonce` and `isValidSignature` with mock keys, alongside email
///         recovery. Real signatures are in `OwnerSignatures.t.sol`.
contract RelayedCallsTest is Base {
    bytes32 internal key0;
    bytes32 internal key1;
    HashSigAccount internal account;
    uint256 internal constant DEADLINE = 2_000_000_000;

    function setUp() public override {
        super.setUp();
        key0 = pqKey("key-0");
        key1 = pqKey("key-1");
        account = newAccount(key0, "relayed");
        vm.deal(address(account), 1 ether);
    }

    function _calls(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (HashSigAccount.Call[] memory calls)
    {
        calls = new HashSigAccount.Call[](1);
        calls[0] = HashSigAccount.Call(target, value, data);
    }

    function _sig(bytes32 key, HashSigAccount.Call[] memory calls, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        return signTagged(key, this.messageOf(account, calls, nonce, DEADLINE), account.TAG_EXECUTE());
    }

    function messageOf(
        HashSigAccount a,
        HashSigAccount.Call[] calldata calls,
        uint256 nonce,
        uint256 deadline
    ) external view returns (bytes32) {
        return a.executeMessage(calls, nonce, deadline);
    }

    function _relay(bytes32 key, HashSigAccount.Call[] memory calls, uint256 nonce) internal {
        account.executeWithSig(calls, nonce, DEADLINE, _sig(key, calls, nonce));
    }

    function test_NoncesAreUnorderedAndOnce() public {
        uint256[4] memory nonces = [uint256(256), 255, 0, type(uint256).max];
        for (uint256 i = 0; i < nonces.length; ++i) {
            HashSigAccount.Call[] memory calls = _calls(address(0xB0B), 1, "");
            assertFalse(account.isNonceSpent(nonces[i]));
            _relay(key0, calls, nonces[i]);
            assertTrue(account.isNonceSpent(nonces[i]));
        }
        assertEq(address(0xB0B).balance, 4);
        assertFalse(account.isNonceSpent(1));
        assertFalse(account.isNonceSpent(257));

        HashSigAccount.Call[] memory again = _calls(address(0xB0B), 1, "");
        bytes memory sig = _sig(key0, again, 255);
        vm.expectRevert(HashSigAccount.NonceAlreadySpent.selector);
        account.executeWithSig(again, 255, DEADLINE, sig);
    }

    function test_FailedCallRevertsTheBatchAndKeepsTheNonce() public {
        HashSigAccount.Call[] memory calls = new HashSigAccount.Call[](2);
        calls[0] = HashSigAccount.Call(address(0xB0B), 1, "");
        calls[1] = HashSigAccount.Call(address(new Reverter()), 0, "");
        bytes memory sig = _sig(key0, calls, 5);
        vm.expectRevert(Reverter.Nope.selector);
        account.executeWithSig(calls, 5, DEADLINE, sig);
        assertFalse(account.isNonceSpent(5));
        assertEq(address(0xB0B).balance, 0);
    }

    function test_CancelNonceWithdrawsASignedBatch() public {
        HashSigAccount.Call[] memory pay = _calls(address(0xB0B), 1, "");
        bytes memory paySig = _sig(key0, pay, 9);

        vm.expectRevert(HashSigAccount.NotSelf.selector);
        account.cancelNonce(9);

        _relay(key0, _calls(address(account), 0, abi.encodeCall(HashSigAccount.cancelNonce, (9))), 10);
        assertTrue(account.isNonceSpent(9));
        vm.expectRevert(HashSigAccount.NonceAlreadySpent.selector);
        account.executeWithSig(pay, 9, DEADLINE, paySig);
    }

    /// A relayed batch may relay another one; the inner one's nonce must differ.
    function test_NestedBatches() public {
        HashSigAccount.Call[] memory inner = _calls(address(0xB0B), 1, "");
        bytes memory innerSig = _sig(key0, inner, 21);
        HashSigAccount.Call[] memory outer = _calls(
            address(account),
            0,
            abi.encodeCall(HashSigAccount.executeWithSig, (inner, 21, DEADLINE, innerSig))
        );
        _relay(key0, outer, 20);
        assertEq(address(0xB0B).balance, 1);

        HashSigAccount.Call[] memory replay = _calls(
            address(account),
            0,
            abi.encodeCall(HashSigAccount.executeWithSig, (inner, 21, DEADLINE, innerSig))
        );
        bytes memory replaySig = _sig(key0, replay, 22);
        vm.expectRevert(HashSigAccount.NonceAlreadySpent.selector);
        account.executeWithSig(replay, 22, DEADLINE, replaySig);
    }

    function test_SignatureForOneUseFailsAsAnother() public {
        HashSigAccount.Call[] memory calls = _calls(address(0xB0B), 1, "");
        bytes32 m0 = this.messageOf(account, calls, 1, DEADLINE);

        // Tagged as a user operation or as a signed hash: refused as a batch.
        bytes memory asUserOp = sign(key0, m0);
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, 1, DEADLINE, asUserOp);
        bytes memory asHash = signTagged(key0, m0, account.TAG_SIGNED_HASH());
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, 1, DEADLINE, asHash);

        // A batch signature is not an ERC-1271 signature of anything.
        bytes memory asBatch = signTagged(key0, account.signedHashMessage(m0), account.TAG_EXECUTE());
        assertEq(account.isValidSignature(m0, asBatch), bytes4(0xffffffff));
        bytes memory good = signTagged(key0, account.signedHashMessage(m0), account.TAG_SIGNED_HASH());
        assertEq(account.isValidSignature(m0, good), bytes4(0x1626ba7e));
    }

    function test_IsValidSignatureWithoutAKey() public {
        HashSigAccount enrolling = factory.createAccount(
            bytes32(0),
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)),
            "no-key"
        );
        bytes memory sig =
            signTagged(key0, enrolling.signedHashMessage(bytes32(0)), enrolling.TAG_SIGNED_HASH());
        assertEq(enrolling.isValidSignature(bytes32(0), sig), bytes4(0xffffffff));
        assertEq(account.isValidSignature(bytes32(0), ""), bytes4(0xffffffff));
    }

    /// The current key vetoes an email request through a relayed batch, and after a recovery
    /// the old key's batches and signatures stop working.
    function test_RelayedVetoAndRecovery() public {
        Email memory e = email(account, key1);
        submit(e);
        _relay(key0, _calls(address(module), 0, abi.encodeCall(EmailRecoveryModule.veto, ())), 1);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));

        submit(email(account, key1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), key1);

        HashSigAccount.Call[] memory calls = _calls(address(0xB0B), 1, "");
        bytes memory oldSig = _sig(key0, calls, 2);
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, 2, DEADLINE, oldSig);
        _relay(key1, calls, 2);
        assertEq(address(0xB0B).balance, 1);

        bytes32 h = keccak256("grant");
        assertEq(
            account.isValidSignature(
                h, signTagged(key0, account.signedHashMessage(h), account.TAG_SIGNED_HASH())
            ),
            bytes4(0xffffffff)
        );
        assertEq(
            account.isValidSignature(
                h, signTagged(key1, account.signedHashMessage(h), account.TAG_SIGNED_HASH())
            ),
            bytes4(0x1626ba7e)
        );
    }
}
