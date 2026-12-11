// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {Exec} from "./lib/Exec.sol";

import {HashSigAccount} from "../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../src/HashSigAccountFactory.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {Account as OZAccount} from "openzeppelin/account/Account.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {Execution} from "openzeppelin/interfaces/draft-IERC7579.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";
import {MockSig} from "./lib/MockSig.sol";

contract HashSigAccountTest is Base {
    bytes32 internal ownerKey;
    HashSigAccount internal account;

    function setUp() public override {
        super.setUp();
        ownerKey = pqKey("pq-key");
        account = newAccount(ownerKey, "acct");
        vm.deal(address(account), 1 ether);
    }

    function _op(bytes memory callData, bytes32 key) internal view returns (PackedUserOperation memory op) {
        op = buildOp(account, callData);
        op.signature = sign(key, opHash(op));
    }

    function _transfer(address to, uint256 value) internal pure returns (bytes memory) {
        return Exec.one(to, value, "");
    }

    function test_ValidOpExecutes() public {
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), ownerKey));
        assertEq(address(0xB0B).balance, 1 wei);
    }

    /// Validation reads the key and writes nothing: there is no one-time state to exhaust or race.
    function test_ValidationIsStateless() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey);
        bytes32 h = opHash(op);
        vm.record();
        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(address(entryPoint));
            assertEq(account.validateUserOp(op, h, 0), 0);
        }
        (, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(writes.length, 0);
    }

    function test_BadSignatureRejected() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), pqKey("wrong key"));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);

        op.signature = hex"1234";
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }

    /// A signature that verifies under another public key is refused: the key carried in the
    /// signature must hash to `signerKey`.
    function test_PublicKeyMustMatchCommitment() public {
        PackedUserOperation memory op = buildOp(account, _transfer(address(0xB0B), 1 wei));
        (bytes32 P, bytes32 root) = MockSig.publicKey("other");
        op.signature = MockSig.sign(P, root, opHash(op));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }

    function test_NoKeyRejectsEverything() public {
        HashSigAccount empty = newAccount(bytes32(0), "empty");
        PackedUserOperation memory op = buildOp(empty, "");
        op.signature = sign(ownerKey, opHash(op));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(op);
    }

    function test_RotationRetiresOldKey() public {
        bytes32 key2 = pqKey("pq-key-2");
        entryPoint.handleOp(
            _op(Exec.one(address(account), 0, abi.encodeCall(HashSigAccount.setSigner, (key2))), ownerKey)
        );
        assertEq(account.signerKey(), key2);
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), key2));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(_op(_transfer(address(0xB0B), 1 wei), ownerKey));
    }

    function test_PrefundPaid() public {
        PackedUserOperation memory op = _op("", ownerKey);
        bytes32 h = opHash(op);
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0.1 ether), 0);
        assertEq(address(entryPoint).balance, 0.1 ether);
    }

    function test_AccessControl() public {
        PackedUserOperation memory op = _op("", ownerKey);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.validateUserOp(op, bytes32(0), 0);
        bytes memory batch = Exec.one(address(0xB0B), 1, "");
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        (bool ok,) = address(account).call(batch);
        ok;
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
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(0xB0B), 1 wei, "");
        calls[1] = Execution(address(0xCAFE), 2 wei, "");
        entryPoint.handleOp(_op(Exec.batch(calls), ownerKey));
        assertEq(address(0xB0B).balance, 1 wei);
        assertEq(address(0xCAFE).balance, 2 wei);
    }

    function test_SignatureLengthIsExact() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey);
        bytes32 h = opHash(op);
        bytes memory sig = op.signature;
        assertEq(sig.length, 5682);
        op.signature = bytes.concat(sig, hex"00");
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0), 1);
        assembly ("memory-safe") {
            mstore(sig, sub(mload(sig), 1))
        }
        op.signature = sig;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, h, 0), 1);
    }

    function test_EntryPointDefaultsToV09() public {
        HashSigAccount impl = new HashSigAccount(IEntryPoint(address(0)), address(1));
        assertEq(address(impl.entryPoint()), 0x433709009B8330FDa32311DF1C2AFA402eD8D009);
        assertEq(address(account.entryPoint()), address(entryPoint));
    }

    function test_SignerKeyAndVerifier() public {
        assertEq(account.signerKey(), ownerKey);
        // With no verifier given, the implementation verifies with its inherited `LeanSphincs`.
        HashSigAccount impl = new HashSigAccount(IEntryPoint(address(entryPoint)), address(0));
        assertEq(impl.verifier(), address(impl));
    }

    // ---------------------------------------------------------------- ERC-1271 (ERC-7739)

    /// A personal-sign message (`PersonalSign(bytes prefixed)` under the account's domain): valid for
    /// this account only.
    function test_PersonalSignSignature() public {
        bytes32 hash = keccak256("\x19Ethereum Signed Message:\n5hello");
        bytes32 signed = _accountTypedHash(
            account, keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        bytes memory sig = sign(ownerKey, signed);
        assertEq(account.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(hash ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
        HashSigAccount other = newAccount(ownerKey, "other");
        assertEq(other.isValidSignature(hash, sig), bytes4(0xffffffff));
        // A user operation signature of the same 32 bytes is not a 1271 signature of `hash`.
        assertEq(account.isValidSignature(hash, sign(ownerKey, hash)), bytes4(0xffffffff));
    }

    /// ERC-7739's detection request.
    function test_SupportsErc7739() public view {
        bytes32 probe = 0x7739773977397739773977397739773977397739773977397739773977397739;
        assertEq(account.isValidSignature(probe, ""), bytes4(0x77390001));
    }

    function _accountTypedHash(HashSigAccount a, bytes32 structHash) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("HashSigAccount"),
                keccak256("1"),
                block.chainid,
                address(a)
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    // ---------------------------------------------------------------- real leanSPHINCS signatures

    /// Real signatures of user operation hashes by the Rust signer (`crates/mze-sign`), through
    /// `validateUserOp` of a factory-made account that verifies with its inherited `LeanSphincs`: accepted for their
    /// hash, refused for another hash or with a byte changed.
    function test_RustSignedUserOpsValidate() public {
        string memory json = vm.readFile("test/fixtures/lean-sphincs-userops.json");
        bytes memory publicKey = vm.parseJsonBytes(json, ".publicKey");
        HashSigAccountFactory real =
            new HashSigAccountFactory(new HashSigAccount(IEntryPoint(address(entryPoint)), address(0)));
        HashSigAccount acct = real.createAccount(keccak256(publicKey), address(0), "", "rust-signed");
        PackedUserOperation memory op = buildOp(acct, "");
        for (uint256 i = 0; i < 3; ++i) {
            string memory entry = string.concat(".signatures[", vm.toString(i), "]");
            bytes32 h = vm.parseJsonBytes32(json, string.concat(entry, ".userOpHash"));
            op.signature = vm.parseJsonBytes(json, string.concat(entry, ".signature"));
            vm.startPrank(address(entryPoint));
            assertEq(acct.validateUserOp(op, h, 0), 0);
            assertEq(acct.validateUserOp(op, h ^ bytes32(uint256(1)), 0), 1);
            op.signature[36 + 100] ^= 0x01;
            assertEq(acct.validateUserOp(op, h, 0), 1);
            vm.stopPrank();
        }
    }
}
