// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {IDkimEmailVerifier} from "../src/interfaces/IDkimEmailVerifier.sol";
import {DkimNames} from "../src/lib/DkimNames.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";

contract EmailRecoveryModuleTest is Base {
    bytes32 internal key0;
    bytes32 internal key1;
    bytes32 internal key2;

    function setUp() public override {
        super.setUp();
        key0 = pqKey("pq-key-0");
        key1 = pqKey("pq-key-1");
        key2 = pqKey("pq-key-2");
    }

    // ---------------------------------------------------------------- happy paths

    function test_EnrolByEmail() public {
        HashSigAccount account = newAccount(bytes32(0), "enrol");
        assertEq(account.signerKey(), bytes32(0));

        submit(email(account, key1));
        EmailRecoveryModule.Pending memory p = module.pendingOf(address(account));
        assertEq(p.newKey, key1);
        // No key, so no veto: the account's delay does not apply, only the fixed enrolment delay.
        assertEq(p.executeAfter, vm.getBlockTimestamp() + module.ENROL_DELAY());
        assertEq(p.expiresAt, p.executeAfter + module.EXECUTION_WINDOW());

        vm.warp(vm.getBlockTimestamp() + module.ENROL_DELAY());
        module.execute(address(account));
        assertEq(account.signerKey(), key1);
    }

    function test_RecoverAfterTimelock() public {
        HashSigAccount account = newAccount(key0, "recover");
        submit(email(account, key1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), key1);
        // The new key works; the old one does not.
        userOp(account, key1, abi.encodeCall(HashSigAccount.execute, (address(0xbeef), 0, "")));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        userOp(account, key0, abi.encodeCall(HashSigAccount.execute, (address(0xbeef), 0, "")));
    }

    function test_CommandForMatchesEmail() public {
        HashSigAccount account = newAccount(key0, "cmd");
        string memory s = module.commandFor(address(account), key1, 1_900_000_000);
        assertEq(
            s,
            string.concat(
                "monad-zk-email: set key 0x",
                _hex32(key1),
                " for account 0x",
                _hex20(address(account)),
                " on chain 143 nonce 1 expires 1900000000 via 0x",
                _hex20(address(module))
            )
        );
    }

    // ---------------------------------------------------------------- timelock and veto

    function test_ExecuteBeforeDelayReverts() public {
        HashSigAccount account = newAccount(key0, "early");
        submit(email(account, key1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY - 1);
        vm.expectRevert(EmailRecoveryModule.TimelockActive.selector);
        module.execute(address(account));
    }

    function test_VetoByCurrentKey() public {
        HashSigAccount account = newAccount(key0, "veto");
        Email memory e = email(account, key1);
        submit(e);
        exec(account, key0, address(module), abi.encodeCall(EmailRecoveryModule.veto, ()));

        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));
        assertEq(account.signerKey(), key0);

        // The vetoed email cannot be resubmitted.
        submitReverts(e, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_VetoOnlyFromAccount() public {
        HashSigAccount account = newAccount(key0, "veto-other");
        submit(email(account, key1));
        vm.prank(address(0xBAD));
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.veto();
        assertEq(module.pendingOf(address(account)).newKey, key1);
    }

    function test_SecondRequestWhilePendingReverts() public {
        HashSigAccount account = newAccount(key0, "double");
        submit(email(account, key1));
        Email memory e2 = email(account, key2);
        e2.nullifier = (keccak256("other email"));
        submitReverts(e2, EmailRecoveryModule.RequestPending.selector);
    }

    function test_ConfigureCancelsPendingAndAdvancesNonce() public {
        HashSigAccount account = newAccount(key0, "reconfig");
        Email memory e = email(account, key1);
        exec(
            account,
            key0,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY))
        );
        // Written for the old nonce: no longer valid.
        submitReverts(e, IStarkVerifier.InvalidProof.selector);

        submit(email(account, key1));
        exec(
            account,
            key0,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY))
        );
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
    }

    // ---------------------------------------------------------------- replay

    function test_ReplaySameProofReverts() public {
        HashSigAccount account = newAccount(key0, "replay");
        Email memory e = email(account, key1);
        submit(e);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));

        submitReverts(e, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_NullifierIsGlobal() public {
        HashSigAccount a = newAccount(key0, "a");
        HashSigAccount b = newAccount(key0, "b");
        Email memory ea = email(a, key1);
        submit(ea);
        Email memory eb = email(b, key1);
        eb.nullifier = ea.nullifier;
        submitReverts(eb, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_OldNonceReverts() public {
        HashSigAccount account = newAccount(key0, "nonce");
        Email memory e = email(account, key1);
        submit(e);
        exec(account, key0, address(module), abi.encodeCall(EmailRecoveryModule.veto, ()));
        // A different email written for the consumed nonce.
        e.nullifier = (keccak256("second email, same nonce"));
        submitReverts(e, IStarkVerifier.InvalidProof.selector);
    }

    // ---------------------------------------------------------------- binding

    function test_WrongChainIdReverts() public {
        HashSigAccount account = newAccount(key0, "chain");
        Email memory e = email(account, key1);
        e.chainId = 10_143;
        submitReverts(e, IStarkVerifier.InvalidProof.selector);

        // The same email (signed for chain 143) replayed on another chain.
        Email memory honest = email(account, key1);
        bytes memory proof = prove(honest);
        vm.chainId(10_143);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(requestOf(honest), proof);
    }

    function test_WrongAccountReverts() public {
        HashSigAccount a = newAccount(key0, "victim");
        HashSigAccount b = newAccount(key0, "other");
        Email memory e = email(a, key1);
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        r.account = address(b);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(r, proof);
    }

    function test_SubstitutedKeyReverts() public {
        HashSigAccount account = newAccount(key0, "subst");
        Email memory e = email(account, key1);
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        r.newKey = key2;
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(r, proof);
    }

    function test_WrongCommitmentReverts() public {
        HashSigAccount account = newAccount(key0, "commit");
        Email memory e = email(account, key1);
        e.commitment = (keccak256("mallory@example.com"));
        submitReverts(e, IStarkVerifier.InvalidProof.selector);
    }

    function test_ExpiredCommandReverts() public {
        HashSigAccount account = newAccount(key0, "expiry");
        Email memory e = email(account, key1);
        vm.warp(uint256(e.expiry) + 1);
        submitReverts(e, EmailRecoveryModule.Expired.selector);
    }

    function test_ModuleNotEnabledReverts() public {
        HashSigAccount account = newAccount(key0, "disabled");
        Email memory e = email(account, key1);
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        submitReverts(e, EmailRecoveryModule.ModuleNotEnabled.selector);
    }

    function test_WrongNullifierReverts() public {
        HashSigAccount account = newAccount(key0, "nullifier");
        Email memory e = email(account, key1);
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        r.nullifier = bytes32(type(uint256).max);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(r, proof);
    }

    function test_NonCanonicalDomainReverts() public {
        HashSigAccount account = newAccount(key0, "case");
        EmailRecoveryModule.Request memory r = requestOf(email(account, key1));
        r.domain = "Example.com";
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        module.request(r, hex"");
    }

    function test_ConfigureRejectsBadDelayAndCommitment() public {
        vm.expectRevert(EmailRecoveryModule.InvalidDelay.selector);
        module.configure(commitment, 1 hours);
        vm.expectRevert(EmailRecoveryModule.ZeroCommitment.selector);
        module.configure(bytes32(0), 2 days);
    }

    function test_LayoutMismatchRejected() public {
        address bad = address(0x1234);
        vm.mockCall(bad, abi.encodeCall(IDkimEmailVerifier.publicInputLayout, ()), abi.encode(bytes32("v0")));
        vm.expectRevert(EmailRecoveryModule.LayoutMismatch.selector);
        new EmailRecoveryModule(IDkimEmailVerifier(bad), registry);
    }

    // ---------------------------------------------------------------- DKIM key lifecycle

    function test_DkimKeyRotationMidTimelockDropsRequest() public {
        HashSigAccount account = newAccount(key0, "rotate");
        submit(email(account, key1));
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), key1, EmailRecoveryModule.DropReason.DkimKeyChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), key0);
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
    }

    function test_RevokedKeyRejectedAtRequest() public {
        HashSigAccount account = newAccount(key0, "revoked");
        registry.revokeKey(keccak256(modulus1));
        Email memory e = email(account, key1);
        submitReverts(e, DkimKeyRegistry.KeyIsRevoked.selector);
    }

    function test_RevokedMidTimelockDropsRequest() public {
        HashSigAccount account = newAccount(key0, "revoked-mid");
        submit(email(account, key1));
        registry.revokeKey(keccak256(modulus1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), key1, EmailRecoveryModule.DropReason.DkimKeyChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), key0);
    }

    function test_UnregisteredSlotReverts() public {
        HashSigAccount account = newAccount(key0, "slot");
        Email memory e = email(account, key1);
        e.selector = "other";
        submitReverts(e, DkimKeyRegistry.NoActiveKey.selector);
    }

    function test_PinnedAccountRefusesRotatedKey() public {
        HashSigAccount account = newAccount(key0, "pinned");
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Pinned, keccak256(modulus1))
            )
        );
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);

        Email memory e = email(account, key1);
        e.modulus = modulus2;
        submitReverts(e, DkimKeyRegistry.PinMismatch.selector);
    }

    function test_OverrideSurvivesGovernanceRotation() public {
        HashSigAccount account = newAccount(key0, "override");
        bytes memory own = fakeModulus("account-chosen");
        bytes32 ownHash = registry.storeKey(own);
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, ownHash))
        );
        Email memory e = email(account, key1);
        e.modulus = own;
        submit(e);

        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), key1);
    }

    function test_KeyRotationPendingRevertsBeforeVerifier() public {
        CalldataEcho echo = new CalldataEcho();
        EmailRecoveryModule m = new EmailRecoveryModule(IDkimEmailVerifier(address(echo)), registry);
        HashSigAccount account = factory.createAccount(
            key0,
            address(m),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)),
            "rot-before-verify"
        );
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        EmailRecoveryModule.Request memory r = EmailRecoveryModule.Request({
            account: address(account),
            domain: DOMAIN,
            selector: SELECTOR,
            newKey: key1,
            expiry: uint64(vm.getBlockTimestamp() + 7 days),
            nullifier: keccak256("rot-before-verify")
        });
        // If `_verify` ran first, `CalldataEcho` would revert with `Echo` instead.
        vm.expectRevert(EmailRecoveryModule.KeyRotationPending.selector);
        m.request(r, hex"");
    }

    function test_ReplaceExpiredRequestEmitsDropped() public {
        HashSigAccount account = newAccount(key0, "replace-expired");
        submit(email(account, key1));
        vm.warp(uint256(module.pendingOf(address(account)).expiresAt) + 1);

        Email memory e = email(account, key2);
        EmailRecoveryModule.Request memory r = requestOf(e);
        bytes memory proof = prove(e);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), key1, EmailRecoveryModule.DropReason.Expired
        );
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeRequested(
            address(account),
            key2,
            slotId,
            keccak256(modulus1),
            uint64(vm.getBlockTimestamp() + RECOVERY_DELAY),
            false
        );
        module.request(r, proof);
        assertEq(module.pendingOf(address(account)).newKey, key2);
    }

    function test_ReplaceDkimChangedRequestEmitsDropped() public {
        HashSigAccount account = newAccount(key0, "replace-dkim");
        submit(email(account, key1));
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);

        Email memory e = email(account, key2);
        e.modulus = modulus2;
        EmailRecoveryModule.Request memory r = requestOf(e);
        bytes memory proof = prove(e);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), key1, EmailRecoveryModule.DropReason.DkimKeyChanged
        );
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeRequested(
            address(account),
            key2,
            slotId,
            keccak256(modulus2),
            uint64(vm.getBlockTimestamp() + RECOVERY_DELAY),
            false
        );
        module.request(r, proof);
        assertEq(module.pendingOf(address(account)).newKey, key2);

        // If both expired and DKIM-key-changed, Expired takes precedence, matching `execute`.
        vm.warp(uint256(module.pendingOf(address(account)).expiresAt) + 1);
        bytes memory modulus3 = fakeModulus("key-3");
        registry.proposeKey(DOMAIN, SELECTOR, modulus3);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        Email memory e3 = email(account, key1);
        e3.modulus = modulus3;
        EmailRecoveryModule.Request memory r3 = requestOf(e3);
        bytes memory proof3 = prove(e3);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), key2, EmailRecoveryModule.DropReason.Expired
        );
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeRequested(
            address(account),
            key1,
            slotId,
            keccak256(modulus3),
            uint64(vm.getBlockTimestamp() + RECOVERY_DELAY),
            false
        );
        module.request(r3, proof3);
    }

    // ---------------------------------------------------------------- verifier calldata

    /// The hand-built verifier call is byte-for-byte the ABI encoder's, for proofs of any length.
    function testFuzz_VerifierCalldataIsStandardAbi(bytes memory proof) public {
        CalldataEcho echo = new CalldataEcho();
        EmailRecoveryModule m = new EmailRecoveryModule(IDkimEmailVerifier(address(echo)), registry);
        HashSigAccount account = factory.createAccount(
            key0,
            address(m),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)),
            "abi"
        );
        EmailRecoveryModule.Request memory r = EmailRecoveryModule.Request({
            account: address(account),
            domain: DOMAIN,
            selector: SELECTOR,
            newKey: key1,
            expiry: uint64(vm.getBlockTimestamp() + 1 days),
            nullifier: keccak256("abi")
        });
        uint32[] memory inputs = m.publicInputs(
            r, commitment, m.configOf(address(account)).nonce, registry.keyInfo(keccak256(modulus1)).pointer
        );
        bytes memory expected = abi.encodeCall(IStarkVerifier.verify, (inputs, proof));
        vm.expectRevert(
            abi.encodeWithSelector(CalldataEcho.Echo.selector, keccak256(expected), expected.length)
        );
        m.request(r, proof);
    }

    // ---------------------------------------------------------------- helpers

    function _hex32(bytes32 v) internal pure returns (string memory) {
        return _hex(uint256(v), 32);
    }

    function _hex20(address a) internal pure returns (string memory) {
        return _hex(uint160(a), 20);
    }

    function _hex(uint256 v, uint256 n) internal pure returns (string memory) {
        bytes memory s = bytes(vm.toString(abi.encodePacked(bytes32(v))));
        // vm.toString(bytes) is "0x" + 64 lowercase hex chars; keep the last 2n.
        bytes memory out = new bytes(2 * n);
        for (uint256 i = 0; i < 2 * n; ++i) {
            out[i] = s[2 + 64 - 2 * n + i];
        }
        return string(out);
    }
}

/// @notice A stand-in verifier that reverts with the hash and length of the calldata it received.
contract CalldataEcho {
    error Echo(bytes32 dataHash, uint256 length);

    function publicInputLayout() external pure returns (bytes32) {
        return keccak256("monad-zk-email.dkim-public-inputs.v2");
    }

    fallback() external {
        revert Echo(keccak256(msg.data), msg.data.length);
    }
}
