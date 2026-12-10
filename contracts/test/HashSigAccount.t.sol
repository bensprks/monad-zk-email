// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IHashSigVerifier} from "monad-pq-zk/sig/IHashSigVerifier.sol";
import {TargetSumXmss} from "monad-pq-zk/sig/TargetSumXmss.sol";
import {TargetSumXmssVerifier} from "monad-pq-zk/sig/TargetSumXmssVerifier.sol";

import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";
import {TestXmss} from "./lib/TestXmss.sol";

contract HashSigAccountTest is Base {
    bytes32 internal ownerKey;
    HashSigAccount internal account;

    function setUp() public override {
        super.setUp();
        ownerKey = xmssKey("pq-key");
        account = newAccount(ownerKey, "acct");
        vm.deal(address(account), 1 ether);
    }

    function _op(bytes memory callData, bytes32 key, uint256 leaf)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = buildOp(account, callData);
        op.signature = sign(key, opHash(op), leaf);
    }

    function _transfer(address to, uint256 value) internal pure returns (bytes memory) {
        return abi.encodeCall(HashSigAccount.execute, (to, value, ""));
    }

    function test_ValidOpMarksLeaf() public {
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), ownerKey, 7));
        assertEq(address(0xB0B).balance, 1 wei);
        assertTrue(account.isLeafUsed(1, 7));
        assertFalse(account.isLeafUsed(1, 6));
    }

    function test_LeafReuseRejected() public {
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), ownerKey, 7));
        // A different message on the same one-time leaf.
        PackedUserOperation memory again = _op(_transfer(address(0xB0B), 2 wei), ownerKey, 7);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(again);
    }

    function test_BadSignatureRejected() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), xmssKey("wrong key"), 0);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);

        op.signature = hex"1234";
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }

    function test_NoKeyRejectsEverything() public {
        HashSigAccount empty = newAccount(bytes32(0), "empty");
        PackedUserOperation memory op = buildOp(empty, "");
        op.signature = sign(ownerKey, opHash(op), 0);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }

    function test_RotationStartsFreshLeaves() public {
        bytes32 key2 = xmssKey("pq-key-2");
        entryPoint.handleOp(
            _op(
                abi.encodeCall(
                    HashSigAccount.execute,
                    (address(account), 0, abi.encodeCall(HashSigAccount.setSigner, (key2)))
                ),
                ownerKey,
                0
            )
        );
        assertEq(account.signerKey(), key2);
        assertEq(account.keyEpoch(), 2);
        // Leaf 0 of the new key is unused.
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), key2, 0));
        // The old key no longer signs.
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), ownerKey, 1));
    }

    function test_PrefundPaid() public {
        PackedUserOperation memory op = _op("", ownerKey, 0);
        bytes32 h = opHash(op);
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0.1 ether), 0);
        assertEq(address(entryPoint).balance, 0.1 ether);
    }

    function test_AccessControl() public {
        PackedUserOperation memory op = _op("", ownerKey, 0);
        vm.expectRevert(HashSigAccount.NotEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(HashSigAccount.NotEntryPointOrSelf.selector);
        account.execute(address(0xB0B), 1, "");
        vm.expectRevert(HashSigAccount.NotEntryPointOrSelf.selector);
        account.executeBatch(new HashSigAccount.Call[](0));
        vm.expectRevert(HashSigAccount.NotSelf.selector);
        account.setSigner(bytes32(uint256(1)));
        vm.expectRevert(HashSigAccount.NotSelf.selector);
        account.setRecoveryModule(address(0), "");
        vm.expectRevert(HashSigAccount.NotRecoveryModule.selector);
        account.setSignerFromModule(bytes32(uint256(1)));
        vm.expectRevert(HashSigAccount.AlreadyInitialized.selector);
        account.initialize(bytes32(uint256(1)), address(0), "");
    }

    function test_ImplementationCannotBeInitialized() public {
        HashSigAccount impl = factory.implementation();
        vm.expectRevert(HashSigAccount.AlreadyInitialized.selector);
        impl.initialize(bytes32(uint256(1)), address(0), "");
    }

    function test_FactoryIsDeterministic() public {
        bytes memory init = abi.encodeWithSignature("configure(bytes32,uint64)", commitment, RECOVERY_DELAY);
        address predicted = factory.getAddress(ownerKey, address(module), init, "acct");
        assertEq(predicted, address(account));
        // Same salt, different key: different address.
        assertTrue(factory.getAddress(keccak256("x"), address(module), init, "acct") != predicted);
        // Re-creating returns the existing account.
        assertEq(address(factory.createAccount(ownerKey, address(module), init, "acct")), predicted);
    }

    function test_ExecuteBatch() public {
        HashSigAccount.Call[] memory calls = new HashSigAccount.Call[](2);
        calls[0] = HashSigAccount.Call(address(0xB0B), 1 wei, "");
        calls[1] = HashSigAccount.Call(address(0xCAFE), 2 wei, "");
        entryPoint.handleOp(_op(abi.encodeCall(HashSigAccount.executeBatch, (calls)), ownerKey, 3));
        assertEq(address(0xCAFE).balance, 2 wei);
    }

    // ---------------------------------------------------------------- signature scheme

    function test_SignatureParameters() public view {
        assertEq(
            TargetSumXmss.Params.unwrap(account.SIG_PARAMS()),
            TargetSumXmss.Params.unwrap(TargetSumXmss.W16_V32_H14)
        );
        (uint256 b, uint256 v,, uint256 h) = TargetSumXmss.unpack(account.SIG_PARAMS());
        assertEq(b, 4);
        assertEq(v, 32);
        assertEq(h, 14);
        assertEq(TargetSumXmss.encodedSignatureLength(account.SIG_PARAMS()), 1600);
        assertEq(TestXmss.SIGNATURE_LENGTH, 1600);
    }

    /// The inlined library accepts exactly what a deployed `TargetSumXmssVerifier` with the same
    /// parameters accepts, for the valid signature and for every single-byte mutation of it.
    function testFuzz_AgreesWithVerifierContract(uint256 pos, uint8 mask, uint256 leaf) public {
        TargetSumXmssVerifier verifier = new TargetSumXmssVerifier(TargetSumXmss.W16_V32_H14);
        assertEq(verifier.treeHeight(), 14);
        leaf = bound(leaf, 0, 15);
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey, leaf);
        bytes32 h = opHash(op);
        assertEq(verifier.verify(ownerKey, h, op.signature), leaf);

        bytes memory sig = op.signature;
        pos = bound(pos, 0, sig.length - 1);
        if (mask == 0) mask = 1;
        sig[pos] = sig[pos] ^ bytes1(mask);
        bool contractAccepts;
        try verifier.verify(ownerKey, h, sig) {
            contractAccepts = true;
        } catch (bytes memory err) {
            assertEq(bytes4(err), IHashSigVerifier.InvalidSignature.selector);
        }
        assertFalse(contractAccepts);
        op.signature = sig;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0), 1);
        assertFalse(account.isLeafUsed(1, leaf));
    }

    function test_SignatureLengthIsExact() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey, 0);
        bytes32 h = opHash(op);
        bytes memory sig = op.signature;
        op.signature = bytes.concat(sig, hex"00");
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0), 1);
        assembly ("memory-safe") {
            mstore(sig, sub(mload(sig), 32))
        }
        op.signature = sig;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0), 1);
    }

    /// The leaf index travels in the signature and is bound by it: the same signature presented
    /// under another index, including one past the tree, is refused.
    function test_LeafIndexIsBound() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey, 3);
        bytes32 h = opHash(op);
        bytes memory sig = op.signature;
        uint256[3] memory others = [uint256(2), 3 + (1 << 14), type(uint256).max];
        for (uint256 i = 0; i < others.length; ++i) {
            uint256 idx = others[i];
            assembly ("memory-safe") {
                mstore(add(sig, 0x60), idx)
            }
            op.signature = sig;
            vm.prank(address(entryPoint));
            assertEq(account.validateUserOp(op, h, 0), 1);
        }
    }
}
