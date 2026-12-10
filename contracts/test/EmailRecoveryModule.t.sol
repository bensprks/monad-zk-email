// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PublicInputs} from "monad-pq-zk/stark/PublicInputs.sol";
import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {IDkimEmailVerifier} from "../src/interfaces/IDkimEmailVerifier.sol";
import {DkimNames} from "../src/lib/DkimNames.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";

contract EmailRecoveryModuleTest is Base {
    bytes32 internal constant KEY0 = keccak256("pq-key-0");
    bytes32 internal constant KEY1 = keccak256("pq-key-1");
    bytes32 internal constant KEY2 = keccak256("pq-key-2");

    // ---------------------------------------------------------------- happy paths

    function test_EnrolByEmail() public {
        HashSigAccount account = newAccount(bytes32(0), "enrol");
        assertEq(account.signerKey(), bytes32(0));

        submit(email(account, KEY1));
        EmailRecoveryModule.Pending memory p = module.pendingOf(address(account));
        assertEq(p.newKey, KEY1);
        assertEq(p.executeAfter, vm.getBlockTimestamp() + RECOVERY_DELAY);

        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), KEY1);
        assertEq(account.keyEpoch(), 1);
    }

    function test_RecoverAfterTimelock() public {
        HashSigAccount account = newAccount(KEY0, "recover");
        submit(email(account, KEY1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), KEY1);
        assertEq(account.keyEpoch(), 2);
        // The new key works; the old one does not.
        userOp(account, KEY1, abi.encodeCall(HashSigAccount.execute, (address(0xbeef), 0, "")));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        userOp(account, KEY0, abi.encodeCall(HashSigAccount.execute, (address(0xbeef), 0, "")));
    }

    function test_CommandForMatchesEmail() public {
        HashSigAccount account = newAccount(KEY0, "cmd");
        string memory s = module.commandFor(address(account), KEY1, 1_900_000_000);
        assertEq(
            s,
            string.concat(
                "monad-zk-email: set key 0x",
                _hex32(KEY1),
                " for account 0x",
                _hex20(address(account)),
                " on chain 143 nonce 1 expires 1900000000 via 0x",
                _hex20(address(module))
            )
        );
    }

    // ---------------------------------------------------------------- timelock and veto

    function test_ExecuteBeforeDelayReverts() public {
        HashSigAccount account = newAccount(KEY0, "early");
        submit(email(account, KEY1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY - 1);
        vm.expectRevert(EmailRecoveryModule.TimelockActive.selector);
        module.execute(address(account));
    }

    function test_VetoByCurrentKey() public {
        HashSigAccount account = newAccount(KEY0, "veto");
        Email memory e = email(account, KEY1);
        submit(e);
        exec(account, KEY0, address(module), abi.encodeCall(EmailRecoveryModule.veto, ()));

        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));
        assertEq(account.signerKey(), KEY0);

        // The vetoed email cannot be resubmitted.
        submitReverts(e, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_VetoOnlyFromAccount() public {
        HashSigAccount account = newAccount(KEY0, "veto-other");
        submit(email(account, KEY1));
        vm.prank(address(0xBAD));
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.veto();
        assertEq(module.pendingOf(address(account)).newKey, KEY1);
    }

    function test_SecondRequestWhilePendingReverts() public {
        HashSigAccount account = newAccount(KEY0, "double");
        submit(email(account, KEY1));
        Email memory e2 = email(account, KEY2);
        e2.nullifier = PublicInputs.reduce(keccak256("other email"));
        submitReverts(e2, EmailRecoveryModule.RequestPending.selector);
    }

    function test_ConfigureCancelsPendingAndAdvancesNonce() public {
        HashSigAccount account = newAccount(KEY0, "reconfig");
        Email memory e = email(account, KEY1);
        exec(
            account,
            KEY0,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY))
        );
        // Written for the old nonce: no longer valid.
        submitReverts(e, IStarkVerifier.InvalidProof.selector);

        submit(email(account, KEY1));
        exec(
            account,
            KEY0,
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY))
        );
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
    }

    // ---------------------------------------------------------------- replay

    function test_ReplaySameProofReverts() public {
        HashSigAccount account = newAccount(KEY0, "replay");
        Email memory e = email(account, KEY1);
        submit(e);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));

        submitReverts(e, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_NullifierIsGlobal() public {
        HashSigAccount a = newAccount(KEY0, "a");
        HashSigAccount b = newAccount(KEY0, "b");
        Email memory ea = email(a, KEY1);
        submit(ea);
        Email memory eb = email(b, KEY1);
        eb.nullifier = ea.nullifier;
        submitReverts(eb, EmailRecoveryModule.NullifierUsed.selector);
    }

    function test_OldNonceReverts() public {
        HashSigAccount account = newAccount(KEY0, "nonce");
        Email memory e = email(account, KEY1);
        submit(e);
        exec(account, KEY0, address(module), abi.encodeCall(EmailRecoveryModule.veto, ()));
        // A different email written for the consumed nonce.
        e.nullifier = PublicInputs.reduce(keccak256("second email, same nonce"));
        submitReverts(e, IStarkVerifier.InvalidProof.selector);
    }

    // ---------------------------------------------------------------- binding

    function test_WrongChainIdReverts() public {
        HashSigAccount account = newAccount(KEY0, "chain");
        Email memory e = email(account, KEY1);
        e.chainId = 10_143;
        submitReverts(e, IStarkVerifier.InvalidProof.selector);

        // The same email (signed for chain 143) replayed on another chain.
        Email memory honest = email(account, KEY1);
        bytes memory proof = prove(honest);
        vm.chainId(10_143);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(requestOf(honest), proof);
    }

    function test_WrongAccountReverts() public {
        HashSigAccount a = newAccount(KEY0, "victim");
        HashSigAccount b = newAccount(KEY0, "other");
        Email memory e = email(a, KEY1);
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        r.account = address(b);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(r, proof);
    }

    function test_SubstitutedKeyReverts() public {
        HashSigAccount account = newAccount(KEY0, "subst");
        Email memory e = email(account, KEY1);
        bytes memory proof = prove(e);
        EmailRecoveryModule.Request memory r = requestOf(e);
        r.newKey = KEY2;
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        module.request(r, proof);
    }

    function test_WrongCommitmentReverts() public {
        HashSigAccount account = newAccount(KEY0, "commit");
        Email memory e = email(account, KEY1);
        e.commitment = PublicInputs.reduce(keccak256("mallory@example.com"));
        submitReverts(e, IStarkVerifier.InvalidProof.selector);
    }

    function test_ExpiredCommandReverts() public {
        HashSigAccount account = newAccount(KEY0, "expiry");
        Email memory e = email(account, KEY1);
        vm.warp(uint256(e.expiry) + 1);
        submitReverts(e, EmailRecoveryModule.Expired.selector);
    }

    function test_ModuleNotEnabledReverts() public {
        HashSigAccount account = newAccount(KEY0, "disabled");
        Email memory e = email(account, KEY1);
        exec(
            account,
            KEY0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        submitReverts(e, EmailRecoveryModule.ModuleNotEnabled.selector);
    }

    function test_NonCanonicalNullifierReverts() public {
        HashSigAccount account = newAccount(KEY0, "canon");
        Email memory e = email(account, KEY1);
        e.nullifier = bytes32(type(uint256).max);
        EmailRecoveryModule.Request memory r = requestOf(e);
        vm.expectRevert(PublicInputs.NonCanonicalDigest.selector);
        module.request(r, hex"");
    }

    function test_NonCanonicalDomainReverts() public {
        HashSigAccount account = newAccount(KEY0, "case");
        EmailRecoveryModule.Request memory r = requestOf(email(account, KEY1));
        r.domain = "Example.com";
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        module.request(r, hex"");
    }

    function test_ConfigureRejectsBadDelayAndCommitment() public {
        vm.expectRevert(EmailRecoveryModule.InvalidDelay.selector);
        module.configure(commitment, 1 hours);
        vm.expectRevert(PublicInputs.NonCanonicalDigest.selector);
        module.configure(bytes32(type(uint256).max), 2 days);
    }

    function test_LayoutMismatchRejected() public {
        address bad = address(0x1234);
        vm.mockCall(bad, abi.encodeCall(IDkimEmailVerifier.publicInputLayout, ()), abi.encode(bytes32("v0")));
        vm.expectRevert(EmailRecoveryModule.LayoutMismatch.selector);
        new EmailRecoveryModule(IDkimEmailVerifier(bad), registry);
    }

    // ---------------------------------------------------------------- DKIM key lifecycle

    function test_DkimKeyRotationMidTimelockBlocksExecute() public {
        HashSigAccount account = newAccount(KEY0, "rotate");
        submit(email(account, KEY1));
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(EmailRecoveryModule.DkimKeyChanged.selector);
        module.execute(address(account));
    }

    function test_RevokedKeyRejectedAtRequest() public {
        HashSigAccount account = newAccount(KEY0, "revoked");
        registry.revokeKey(keccak256(modulus1));
        Email memory e = email(account, KEY1);
        submitReverts(e, DkimKeyRegistry.KeyIsRevoked.selector);
    }

    function test_RevokedMidTimelockBlocksExecute() public {
        HashSigAccount account = newAccount(KEY0, "revoked-mid");
        submit(email(account, KEY1));
        registry.revokeKey(keccak256(modulus1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        module.execute(address(account));
    }

    function test_UnregisteredSlotReverts() public {
        HashSigAccount account = newAccount(KEY0, "slot");
        Email memory e = email(account, KEY1);
        e.selector = "other";
        submitReverts(e, DkimKeyRegistry.NoActiveKey.selector);
    }

    function test_PinnedAccountRefusesRotatedKey() public {
        HashSigAccount account = newAccount(KEY0, "pinned");
        exec(
            account,
            KEY0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Pinned, keccak256(modulus1))
            )
        );
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);

        Email memory e = email(account, KEY1);
        e.modulus = modulus2;
        submitReverts(e, DkimKeyRegistry.PinMismatch.selector);
    }

    function test_OverrideSurvivesGovernanceRotation() public {
        HashSigAccount account = newAccount(KEY0, "override");
        bytes memory own = fakeModulus("account-chosen");
        bytes32 ownHash = registry.storeKey(own);
        exec(
            account,
            KEY0,
            address(registry),
            abi.encodeCall(DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, ownHash))
        );
        Email memory e = email(account, KEY1);
        e.modulus = own;
        submit(e);

        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), KEY1);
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
