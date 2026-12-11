// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../src/HashSigAccountFactory.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {LeanSphincsVerifier} from "../src/LeanSphincsVerifier.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {DkimEmail100Verifier} from "../src/verifier/DkimEmail100Verifier.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";

/// @title EndToEndDkimTest
/// @notice Email recovery with nothing mocked but the EntryPoint: the 100-bit DKIM verifier on
///         production-profile Plonky3 proofs of two DKIM-signed emails (`mze-prove --eml`, fixtures in
///         `test/fixtures/dkim-e2e/`), the registry, the module, and a `HashSigAccount` clone whose
///         user operations carry real leanSPHINCS signatures from the Rust signer (`mze-sign`).
/// @dev The emails' commands name fixed addresses, so the module, EntryPoint and account are placed
///      there: the account is the factory's ERC-1167 clone of the implementation, written with
///      `vm.etch` and initialized as `createAccount` would. The emails and DKIM key are test-only
///      (`crates/mze-dkim/tests/end_to_end.rs`, `crates/mze-sign/tests/end_to_end.rs`).
contract EndToEndDkimTest is Test {
    using stdJson for string;

    string private constant FIXTURES = "test/fixtures/";
    uint64 private constant GOV_DELAY = 2 days;
    uint64 private constant RECOVERY_DELAY = 3 days;

    DkimKeyRegistry private registry;
    DkimEmail100Verifier private verifier;
    EmailRecoveryModule private module;
    MockEntryPoint private entryPoint;
    HashSigAccount private implementation;
    HashSigAccount private account;

    bytes32 private deviceA;
    bytes32 private deviceB;
    address private recipient;
    bytes32 private commitment;
    bytes32 private slotId;
    bytes32 private keyHash;

    /// One DKIM-signed email: the request it authorizes and the proof of it.
    struct Email {
        EmailRecoveryModule.Request request;
        bytes proof;
        uint32[] publicInputs;
    }

    Email private veto;
    Email private recover;

    function setUp() public {
        string memory ops = vm.readFile(string.concat(FIXTURES, "dkim-e2e-userops.json"));
        vm.chainId(ops.readUint(".chainId"));
        vm.warp(1_800_000_000);

        registry = new DkimKeyRegistry(address(this), GOV_DELAY);
        verifier = new DkimEmail100Verifier();
        deployCodeTo("MockEntryPoint.sol:MockEntryPoint", ops.readAddress(".entryPoint"));
        entryPoint = MockEntryPoint(payable(ops.readAddress(".entryPoint")));
        deployCodeTo(
            "EmailRecoveryModule.sol:EmailRecoveryModule",
            abi.encode(verifier, registry),
            ops.readAddress(".module")
        );
        module = EmailRecoveryModule(ops.readAddress(".module"));
        implementation =
            new HashSigAccount(IEntryPoint(address(entryPoint)), address(new LeanSphincsVerifier()));

        deviceA = ops.readBytes32(".deviceA.signerKey");
        deviceB = ops.readBytes32(".deviceB.signerKey");
        assertEq(deviceA, keccak256(ops.readBytes(".deviceA.publicKey")));
        assertEq(deviceB, keccak256(ops.readBytes(".deviceB.publicKey")));
        recipient = ops.readAddress(".recipient");

        veto = _email("dkim-e2e-veto", 0);
        recover = _email("dkim-e2e-recover", 1);
        string memory e = vm.readFile(string.concat(FIXTURES, "dkim-e2e-veto.json"));
        commitment = e.readBytes32(".commitment");
        (slotId, keyHash) = registry.proposeKey(bytes("example.com"), bytes("s2026"), e.readBytes(".modulus"));
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);

        account = _newAccount(ops.readAddress(".account"));
        assertEq(address(account), veto.request.account);
        vm.deal(address(account), 1 ether);
    }

    // ---------------------------------------------------------------- honest paths

    /// An email someone else sent is vetoed by device A; the owner's next email recovers to device B,
    /// whose signatures then authorize user operations while device A's no longer do.
    function test_VetoThenRecover() public {
        module.request(veto.request, veto.proof);
        assertEq(module.pendingOf(address(account)).newKey, veto.request.newKey);
        assertTrue(module.nullifierUsed(veto.request.nullifier));
        assertEq(module.configOf(address(account)).nonce, 2);

        entryPoint.handleOp(_op(0));
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));
        assertEq(account.signerKey(), deviceA);

        module.request(recover.request, recover.proof);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), deviceB);

        entryPoint.handleOp(_op(1));
        assertEq(recipient.balance, 1);
        PackedUserOperation memory retired = _op(2);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(retired);
    }

    /// The proofs are of exactly the statements the module rebuilds from each request.
    function test_ProofsBindTheModulesStatement() public view {
        (, address pointer) = registry.resolve(address(account), slotId);
        _assertEq(module.publicInputs(veto.request, commitment, 1, pointer), veto.publicInputs);
        _assertEq(module.publicInputs(recover.request, commitment, 2, pointer), recover.publicInputs);
        verifier.verify(veto.publicInputs, veto.proof);
        verifier.verify(recover.publicInputs, recover.proof);
    }

    /// The factory's clone is the code placed at the account's address.
    function test_AccountIsTheFactorysClone() public {
        HashSigAccountFactory factory = new HashSigAccountFactory(implementation);
        HashSigAccount clone = factory.createAccount(
            deviceA,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)),
            0
        );
        assertEq(address(clone).code, address(account).code);
    }

    // ---------------------------------------------------------------- rejections

    /// Another account with the same email, key and nonce: the command names the account.
    function test_WrongAccountRejected() public {
        HashSigAccount other = _newAccount(makeAddr("other account"));
        EmailRecoveryModule.Request memory r = veto.request;
        r.account = address(other);
        _expectVerifierRejects(r, 1, veto.proof);
        module.request(r, veto.proof);
    }

    /// Every field of the request is bound by the proof.
    function test_ChangedRequestFieldsRejected() public {
        EmailRecoveryModule.Request memory r = veto.request;
        r.newKey = deviceB;
        _expectVerifierRejects(r, 1, veto.proof);
        module.request(r, veto.proof);

        r = veto.request;
        r.expiry += 1;
        _expectVerifierRejects(r, 1, veto.proof);
        module.request(r, veto.proof);

        r = veto.request;
        r.nullifier = bytes32(uint256(r.nullifier) ^ 1);
        _expectVerifierRejects(r, 1, veto.proof);
        module.request(r, veto.proof);
    }

    /// The registry's key for the slot was rotated: the proof is under the old key.
    function test_StaleKeyRejected() public {
        registry.proposeKey(bytes("example.com"), bytes("s2026"), _otherModulus());
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        _expectVerifierRejects(veto.request, 1, veto.proof);
        module.request(veto.request, veto.proof);
    }

    function test_RevokedKeyRejected() public {
        registry.revokeKey(keyHash);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        module.request(veto.request, veto.proof);
    }

    /// A key revoked while a change is pending: the change is dropped, not applied.
    function test_KeyRevokedWhilePendingDropsTheChange() public {
        module.request(veto.request, veto.proof);
        registry.revokeKey(keyHash);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), veto.request.newKey, EmailRecoveryModule.DropReason.DkimKeyChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), deviceA);
    }

    /// Bytes flipped across the proof, each rejected by the verifier.
    function test_MutatedProofRejected() public {
        bytes memory proof = veto.proof;
        uint256 n = proof.length;
        uint256[8] memory offsets = [0, 31, 32, n / 7, n / 3, n / 2, (2 * n) / 3, n - 1];
        for (uint256 i = 0; i < offsets.length; ++i) {
            bytes memory mutated = bytes.concat(proof);
            mutated[offsets[i]] = bytes1(uint8(mutated[offsets[i]]) ^ 0x01);
            _expectVerifierRejects(veto.request, 1, mutated);
            module.request(veto.request, mutated);
        }
        vm.expectRevert();
        module.request(veto.request, bytes.concat(proof, hex"00"));
        assertFalse(module.nullifierUsed(veto.request.nullifier));
    }

    function test_ReplayedNullifierRejected() public {
        module.request(veto.request, veto.proof);
        entryPoint.handleOp(_op(0));
        vm.expectRevert(EmailRecoveryModule.NullifierUsed.selector);
        module.request(veto.request, veto.proof);
    }

    /// The recovery email names nonce 2; before the first email is used the account's nonce is 1.
    function test_OutOfOrderEmailRejected() public {
        _expectVerifierRejects(recover.request, 1, recover.proof);
        module.request(recover.request, recover.proof);
    }

    function test_ExpiredEmailRejected() public {
        vm.warp(veto.request.expiry + 1);
        vm.expectRevert(EmailRecoveryModule.Expired.selector);
        module.request(veto.request, veto.proof);
    }

    // ---------------------------------------------------------------- helpers

    function _email(string memory name, uint256 index) private view returns (Email memory e) {
        string memory s = vm.readFile(string.concat(FIXTURES, name, ".json"));
        e.request = EmailRecoveryModule.Request({
            account: s.readAddress(".account"),
            domain: bytes(s.readString(".domain")),
            selector: bytes(s.readString(".selector")),
            newKey: s.readBytes32(".newKey"),
            expiry: uint64(s.readUint(".expiry")),
            nullifier: s.readBytes32(".nullifier")
        });
        assertEq(s.readAddress(".module"), address(module));
        string memory f = vm.readFile(string.concat(FIXTURES, "dkim-e2e/fixture.json"));
        string memory p = string.concat(".proofs[", vm.toString(index), "]");
        e.proof =
            vm.readFileBinary(string.concat(FIXTURES, "dkim-e2e/", f.readString(string.concat(p, ".file"))));
        uint256[] memory pis = f.readUintArray(string.concat(p, ".public_inputs"));
        uint256[] memory want = s.readUintArray(".publicInputs");
        e.publicInputs = new uint32[](pis.length);
        assertEq(pis.length, want.length);
        for (uint256 i = 0; i < pis.length; ++i) {
            assertEq(pis[i], want[i]);
            // forge-lint: disable-next-line(unsafe-typecast)
            e.publicInputs[i] = uint32(pis[i]);
        }
    }

    function _newAccount(address where) private returns (HashSigAccount a) {
        vm.etch(
            where,
            abi.encodePacked(
                hex"363d3d373d3d3d363d73", address(implementation), hex"5af43d82803e903d91602b57fd5bf3"
            )
        );
        a = HashSigAccount(payable(where));
        a.initialize(
            deviceA,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY))
        );
        assertEq(module.configOf(where).nonce, 1);
    }

    /// User operation `i` of the fixture, checked against the EntryPoint's hash of it.
    function _op(uint256 i) private view returns (PackedUserOperation memory op) {
        string memory ops = vm.readFile(string.concat(FIXTURES, "dkim-e2e-userops.json"));
        string memory p = string.concat(".ops[", vm.toString(i), "]");
        op.sender = address(account);
        op.nonce = ops.readUint(string.concat(p, ".nonce"));
        op.callData = ops.readBytes(string.concat(p, ".callData"));
        op.signature = ops.readBytes(string.concat(p, ".signature"));
        assertEq(entryPoint.getUserOpHash(op), ops.readBytes32(string.concat(p, ".userOpHash")));
    }

    /// Expects the next call to revert with exactly the verifier's own error for the statement the
    /// module builds from `r` at `nonce`, so a rejection elsewhere does not pass for the verifier's.
    function _expectVerifierRejects(EmailRecoveryModule.Request memory r, uint64 nonce, bytes memory proof)
        private
    {
        (, address pointer) = registry.resolve(r.account, slotId);
        uint32[] memory inputs = module.publicInputs(r, commitment, nonce, pointer);
        bytes memory err;
        try verifier.verify(inputs, proof) {
            revert("verifier accepted");
        } catch (bytes memory reason) {
            err = reason;
        }
        assertGt(err.length, 0);
        vm.expectRevert(err);
    }

    function _otherModulus() private pure returns (bytes memory m) {
        m = new bytes(256);
        for (uint256 i = 0; i < 8; ++i) {
            bytes32 w = keccak256(abi.encode("rotated key", i));
            for (uint256 j = 0; j < 32; ++j) {
                m[32 * i + j] = w[j];
            }
        }
        m[0] |= 0x80;
        m[255] |= 0x01;
    }

    function _assertEq(uint32[] memory a, uint32[] memory b) private pure {
        assertEq(a.length, b.length);
        for (uint256 i = 0; i < a.length; ++i) {
            assertEq(a[i], b[i]);
        }
    }
}
