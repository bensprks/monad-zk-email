// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../src/HashSigAccountFactory.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {DkimPublicInputs} from "../src/lib/DkimPublicInputs.sol";

import {MockDkimVerifier} from "./mocks/MockDkimVerifier.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";

import {MockLeanSphincsVerifier} from "./mocks/MockLeanSphincsVerifier.sol";
import {MockSig} from "./lib/MockSig.sol";

abstract contract Base is Test {
    uint64 internal constant GOV_DELAY = 2 days;
    uint64 internal constant RECOVERY_DELAY = 3 days;
    bytes internal constant DOMAIN = "example.com";
    bytes internal constant SELECTOR = "s2026";

    DkimKeyRegistry internal registry;
    MockDkimVerifier internal dkimVerifier;
    MockEntryPoint internal entryPoint;
    EmailRecoveryModule internal module;
    HashSigAccountFactory internal factory;

    bytes internal modulus1;
    bytes internal modulus2;
    bytes32 internal slotId;
    bytes32 internal commitment;

    mapping(bytes32 commitment => string label) internal _keyLabels;

    function setUp() public virtual {
        vm.chainId(143);
        vm.warp(1_800_000_000);
        registry = new DkimKeyRegistry(address(this), GOV_DELAY);
        dkimVerifier = new MockDkimVerifier();
        entryPoint = new MockEntryPoint();
        module = new EmailRecoveryModule(dkimVerifier, registry);
        factory =
            new HashSigAccountFactory(new HashSigAccount(address(entryPoint), new MockLeanSphincsVerifier()));

        modulus1 = fakeModulus("key-1");
        modulus2 = fakeModulus("key-2");
        commitment = (keccak256("alice@example.com"));
        (slotId,) = registry.proposeKey(DOMAIN, SELECTOR, modulus1);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
    }

    /// @notice A 2048-bit odd number standing in for an RSA modulus.
    function fakeModulus(bytes memory seed) internal pure returns (bytes memory m) {
        m = new bytes(256);
        for (uint256 i = 0; i < 8; ++i) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j = 0; j < 32; ++j) {
                m[32 * i + j] = w[j];
            }
        }
        m[0] = m[0] | 0x80;
        m[255] = m[255] | 0x01;
    }

    /// @notice The key commitment (`signerKey`) of the mock test key for `label`.
    function pqKey(string memory label) internal returns (bytes32 key) {
        (bytes32 P, bytes32 root) = MockSig.publicKey(label);
        key = MockSig.commitment(P, root);
        _keyLabels[key] = label;
    }

    /// @notice The account signature of `message` under the mock test key with commitment `key`.
    function sign(bytes32 key, bytes32 message) internal view returns (bytes memory) {
        require(bytes(_keyLabels[key]).length != 0, "unknown test key");
        (bytes32 P, bytes32 root) = MockSig.publicKey(_keyLabels[key]);
        return MockSig.sign(P, root, message);
    }

    /// @notice The account signature of `m0 || m1[:4]` under the mock test key with commitment `key`.
    function signTagged(bytes32 key, bytes32 m0, bytes32 m1) internal view returns (bytes memory) {
        require(bytes(_keyLabels[key]).length != 0, "unknown test key");
        (bytes32 P, bytes32 root) = MockSig.publicKey(_keyLabels[key]);
        return MockSig.signTagged(P, root, m0, m1);
    }

    function newAccount(bytes32 key, bytes32 salt) internal returns (HashSigAccount) {
        return factory.createAccount(
            key,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)),
            salt
        );
    }

    /// @notice Runs `callData` on `account` through the EntryPoint, signed by `key`.
    function userOp(HashSigAccount account, bytes32 key, bytes memory callData) internal {
        entryPoint.handleOp(signedOp(account, key, callData));
    }

    /// @notice Built without external calls, so `vm.expectRevert` applies to `handleOp`.
    function signedOp(HashSigAccount account, bytes32 key, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = buildOp(account, callData);
        op.signature = sign(key, opHash(op));
    }

    function opHash(PackedUserOperation memory op) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData),
                address(entryPoint),
                block.chainid
            )
        );
    }

    function buildOp(HashSigAccount account, bytes memory callData)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.callData = callData;
    }

    function exec(HashSigAccount account, bytes32 key, address target, bytes memory data) internal {
        userOp(account, key, abi.encodeCall(HashSigAccount.execute, (target, 0, data)));
    }

    // ---------------------------------------------------------------- the "email"

    struct Email {
        bytes modulus;
        bytes domain;
        bytes selector;
        bytes32 commitment;
        bytes32 newKey;
        address account;
        uint256 chainId;
        uint64 nonce;
        uint64 expiry;
        address module;
        bytes32 nullifier;
    }

    /// @notice An honest email for `account`'s next key change under the current setup.
    function email(HashSigAccount account, bytes32 newKey) internal view returns (Email memory e) {
        e = Email({
            modulus: modulus1,
            domain: DOMAIN,
            selector: SELECTOR,
            commitment: commitment,
            newKey: newKey,
            account: address(account),
            chainId: block.chainid,
            nonce: module.configOf(address(account)).nonce,
            expiry: uint64(vm.getBlockTimestamp() + 7 days),
            module: address(module),
            nullifier: (keccak256(abi.encode("sig", address(account), newKey, vm.getBlockTimestamp())))
        });
    }

    /// @notice The mock proof of `e`: binds exactly the public inputs the email defines.
    function prove(Email memory e) internal pure returns (bytes memory) {
        uint32[] memory inputs = DkimPublicInputs.encode(
            DkimPublicInputs.Statement({
                modulus: e.modulus,
                domain: e.domain,
                selector: e.selector,
                commitment: e.commitment,
                commandHash: DkimPublicInputs.commandHash(
                    e.newKey, e.account, e.chainId, e.nonce, e.expiry, e.module
                ),
                nullifier: e.nullifier
            })
        );
        // Computed here rather than via `dkimVerifier.proofFor`, so `vm.expectRevert` sees `request`.
        return abi.encodePacked(keccak256(abi.encodePacked(inputs)));
    }

    function requestOf(Email memory e) internal pure returns (EmailRecoveryModule.Request memory) {
        return EmailRecoveryModule.Request({
            account: e.account,
            domain: e.domain,
            selector: e.selector,
            newKey: e.newKey,
            expiry: e.expiry,
            nullifier: e.nullifier
        });
    }

    /// @notice Submits `e` expecting `err`. The proof (which calls the SHA-256 precompile) is built
    ///         before `vm.expectRevert`, so the expectation applies to `request`.
    function submitReverts(Email memory e, bytes4 err) internal {
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        vm.expectRevert(err);
        module.request(r, proof);
    }

    function submit(Email memory e) internal {
        module.request(requestOf(e), prove(e));
    }
}
