// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

import {HashSigAccount} from "../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../src/HashSigAccountFactory.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {ILeanSphincsVerifier} from "../src/interfaces/ILeanSphincsVerifier.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";
import {HashSigAccountHarness} from "./lib/HashSigAccountHarness.sol";
import {LeanSphincsVectors} from "./lib/LeanSphincsVectors.sol";
import {MockSig} from "./lib/MockSig.sol";

contract HashSigAccountTest is Base {
    using LeanSphincsVectors for LeanSphincsVectors.Vector;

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
        return abi.encodeCall(HashSigAccount.execute, (to, value, ""));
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
            _op(
                abi.encodeCall(
                    HashSigAccount.execute,
                    (address(account), 0, abi.encodeCall(HashSigAccount.setSigner, (key2)))
                ),
                ownerKey
            )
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
        entryPoint.handleOp(_op(abi.encodeCall(HashSigAccount.executeBatch, (calls)), ownerKey));
        assertEq(address(0xCAFE).balance, 2 wei);
    }

    function test_SignatureLengthIsExact() public {
        PackedUserOperation memory op = _op(_transfer(address(0xB0B), 1 wei), ownerKey);
        bytes32 h = opHash(op);
        bytes memory sig = op.signature;
        assertEq(sig.length, account.SIGNATURE_LENGTH());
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

    // ---------------------------------------------------------------- real leanSPHINCS signatures

    /// With no verifier given, the account verifies with its own (inherited) `LeanSphincs` code.
    function test_DefaultVerifierIsTheImplementation() public {
        HashSigAccount impl = new HashSigAccount(address(entryPoint), ILeanSphincsVerifier(address(0)));
        assertEq(address(impl.sigVerifier()), address(impl));
        assertEq(account.SIGNATURE_LENGTH(), 36 + 5646);
    }

    /// Real signatures of user operation hashes by the Rust signer (`crates/mze-sign`), through
    /// `validateUserOp` of a factory-made account whose implementation verifies with its inherited
    /// `LeanSphincs`: accepted for their hash, refused for another hash or with a byte changed.
    function test_RustSignedUserOpsValidate() public {
        string memory json = vm.readFile("test/fixtures/lean-sphincs-userops.json");
        bytes memory publicKey = vm.parseJsonBytes(json, ".publicKey");
        HashSigAccountFactory real = new HashSigAccountFactory(
            new HashSigAccount(address(entryPoint), ILeanSphincsVerifier(address(0)))
        );
        HashSigAccount acct = real.createAccount(keccak256(publicKey), address(0), "", "rust-signed");
        PackedUserOperation memory op = buildOp(acct, "");
        for (uint256 i = 0; i < 3; ++i) {
            string memory entry = string.concat(".signatures[", vm.toString(i), "]");
            bytes32 h = vm.parseJsonBytes32(json, string.concat(entry, ".userOpHash"));
            op.signature = vm.parseJsonBytes(json, string.concat(entry, ".signature"));
            assertEq(op.signature.length, account.SIGNATURE_LENGTH());
            vm.startPrank(address(entryPoint));
            assertEq(acct.validateUserOp(op, h, 0), 0);
            assertEq(acct.validateUserOp(op, h ^ bytes32(uint256(1)), 0), 1);
            op.signature[36 + 100] ^= 0x01;
            assertEq(acct.validateUserOp(op, h, 0), 1);
            vm.stopPrank();
        }
    }

    /// The Python reference signer's signatures verify through the account's packing, with the
    /// verifier inherited by the account and with a separately deployed `LeanSphincs`; another
    /// message or another key is refused.
    function test_UpstreamVectorsVerifyThroughAccount() public {
        LeanSphincs standalone = new LeanSphincs();
        for (uint256 i = 0; i < LeanSphincsVectors.COUNT; ++i) {
            LeanSphincsVectors.Vector memory v = LeanSphincsVectors.load(i);
            bytes memory sig = v.accountSignature();
            HashSigAccountHarness self =
                new HashSigAccountHarness(address(entryPoint), ILeanSphincsVerifier(address(0)), v.key());
            HashSigAccountHarness ext = new HashSigAccountHarness(
                address(entryPoint), ILeanSphincsVerifier(address(standalone)), v.key()
            );
            assertTrue(standalone.verify(v.P, v.root, v.m0, v.m1, v.sig));
            assertEq(self.validateSignature(v.m0, v.m1, sig), 0);
            assertEq(ext.validateSignature(v.m0, v.m1, sig), 0);
            assertEq(self.validateSignature(v.m0 ^ bytes32(uint256(1)), v.m1, sig), 1);
            assertEq(self.validateSignature(v.m0, v.m1 ^ bytes32(uint256(1) << 224), sig), 1);
            // Vectors 0, 1 and 2, 3 are two keys: a signature by one key is refused by the other.
            LeanSphincsVectors.Vector memory w = LeanSphincsVectors.load(i ^ 2);
            assertEq(self.validateSignature(w.m0, w.m1, w.accountSignature()), 1);
        }
    }

    /// Every byte of the account signature, section by section, with one bit flipped; every bit of
    /// the message; the length one byte shorter and one longer: each is refused.
    function test_StructuredMutationsRejected() public {
        LeanSphincsVectors.Vector memory v = LeanSphincsVectors.load(0);
        HashSigAccountHarness h =
            new HashSigAccountHarness(address(entryPoint), ILeanSphincsVerifier(address(0)), v.key());
        bytes memory sig = v.accountSignature();
        assertEq(h.validateSignature(v.m0, v.m1, sig), 0);

        (string[] memory names, uint256[] memory starts) = _sections();
        uint256 flips;
        for (uint256 s = 0; s < names.length; ++s) {
            uint256 end = s + 1 < starts.length ? starts[s + 1] : sig.length;
            for (uint256 i = starts[s]; i < end; ++i) {
                bytes1 bit = bytes1(uint8(1 << (i % 8)));
                sig[i] ^= bit;
                if (h.validateSignature(v.m0, v.m1, sig) != 1) revert(string.concat("accepted: ", names[s]));
                sig[i] ^= bit;
                ++flips;
            }
        }
        assertEq(flips, 5682);
        for (uint256 i = 0; i < 256; ++i) {
            assertEq(h.validateSignature(v.m0 ^ bytes32(uint256(1) << i), v.m1, sig), 1);
        }
        for (uint256 i = 224; i < 256; ++i) {
            assertEq(h.validateSignature(v.m0, v.m1 ^ bytes32(uint256(1) << i), sig), 1);
        }
        assertEq(h.validateSignature(v.m0, v.m1, bytes.concat(sig, hex"00")), 1);
        bytes memory shorter = bytes.concat(sig);
        assembly ("memory-safe") {
            mstore(shorter, sub(mload(shorter), 1))
        }
        assertEq(h.validateSignature(v.m0, v.m1, shorter), 1);
        assertEq(h.validateSignature(v.m0, v.m1, sig), 0);
    }

    /// The sections of `P || root || sig`: the public key; R; 16 FORS trees of a secret and ten path
    /// nodes; three hypertree layers (bottom first, heights 5, 5, 18) of a counter, 36 WOTS chains and
    /// a path.
    function _sections() internal pure returns (string[] memory names, uint256[] memory starts) {
        uint256 n = 3 + 16 * 11 + 3 + 3 * 36 + (5 + 5 + 18);
        names = new string[](n);
        starts = new uint256[](n);
        uint256 k;
        uint256 offset;
        k = _section(names, starts, k, "P", offset);
        offset += 18;
        k = _section(names, starts, k, "root", offset);
        offset += 18;
        k = _section(names, starts, k, "R", offset);
        offset += 18;
        for (uint256 t = 0; t < 16; ++t) {
            k = _section(names, starts, k, string.concat("FORS ", vm.toString(t), " secret"), offset);
            offset += 18;
            for (uint256 j = 0; j < 10; ++j) {
                k = _section(
                    names, starts, k, string.concat("FORS ", vm.toString(t), " path ", vm.toString(j)), offset
                );
                offset += 18;
            }
        }
        uint8[3] memory heights = [5, 5, 18];
        uint256[3] memory counters;
        for (uint256 l = 0; l < 3; ++l) {
            string memory layer = string.concat("layer ", vm.toString(l), " ");
            counters[l] = offset;
            k = _section(names, starts, k, string.concat(layer, "counter"), offset);
            offset += 4;
            for (uint256 c = 0; c < 36; ++c) {
                k = _section(names, starts, k, string.concat(layer, "chain ", vm.toString(c)), offset);
                offset += 18;
            }
            for (uint256 j = 0; j < heights[l]; ++j) {
                k = _section(names, starts, k, string.concat(layer, "path ", vm.toString(j)), offset);
                offset += 18;
            }
        }
        assertEq(k, n);
        assertEq(offset, 5682);
        // The counters sit where upstream's tests put them: 3186, 3928 and 4670 bytes into `sig`.
        assertEq(counters[0], 36 + 3186);
        assertEq(counters[1], 36 + 3928);
        assertEq(counters[2], 36 + 4670);
    }

    function _section(
        string[] memory names,
        uint256[] memory starts,
        uint256 k,
        string memory name,
        uint256 offset
    ) internal pure returns (uint256) {
        names[k] = name;
        starts[k] = offset;
        return k + 1;
    }
}
