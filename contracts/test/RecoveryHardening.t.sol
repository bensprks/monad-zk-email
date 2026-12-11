// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {IRecoverableAccount} from "../src/interfaces/IAccount.sol";
import {IRecoveryModule} from "../src/interfaces/IRecoveryModule.sol";
import {Base} from "./Base.t.sol";

/// @notice Module changes under any gas limit, per-account slot restrictions, accounts that could
///         never be controlled, and DKIM key rotations timed against a pending request.
contract RecoveryHardeningTest is Base {
    bytes32 internal constant ATTACKER_KEY = keccak256("attacker-key");
    bytes32 internal constant NEW_KEY = keccak256("new-key");

    bytes32 internal key0;
    HashSigAccount internal account;

    function setUp() public override {
        super.setUp();
        key0 = pqKey("pq-key-0");
        account = newAccount(key0, "hardening");
    }

    function _configure() internal view returns (bytes memory) {
        return abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY));
    }

    // ---------------------------------------------------------------- module changes

    /// Removing the module with a pending hostile request, under every gas limit: either the removal
    /// reverts, or the request can never execute, also after re-enabling the module.
    function test_GasLimitedModuleRemovalNeverRevives() public {
        submit(email(account, ATTACKER_KEY));
        bytes memory removal = abi.encodeCall(
            HashSigAccount.execute,
            (address(account), 0, abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), "")))
        );
        uint256 removed;
        for (uint256 g = 8000; g < 400_000; g += 500) {
            uint256 snap = vm.snapshotState();
            vm.prank(address(entryPoint));
            (bool ok,) = address(account).call{gas: g}(removal);
            if (ok) {
                ++removed;
                assertEq(account.recoveryModule(), address(0));
                // Re-enabling without configuring again is refused...
                vm.prank(address(account));
                (bool reenabled,) = address(account)
                    .call(abi.encodeCall(HashSigAccount.setRecoveryModule, (address(module), "")));
                assertFalse(reenabled, "re-enabled without configure");
                // ...and the old request never executes, with or without the module re-enabled.
                vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
                try module.execute(address(account)) {} catch {}
                assertEq(account.signerKey(), key0);
                vm.prank(address(account));
                account.setRecoveryModule(address(module), _configure());
                assertEq(module.pendingOf(address(account)).executeAfter, 0);
            }
            vm.revertToState(snap);
        }
        assertGt(removed, 0);
    }

    /// The removal hook failing (here: reverting) does not let the pending change survive.
    function test_FailedRemovalHookStillDropsPendingChange() public {
        submit(email(account, ATTACKER_KEY));
        vm.mockCallRevert(address(module), abi.encodeCall(IRecoveryModule.onModuleRemoved, ()), "");
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        vm.clearMockedCalls();
        assertGt(module.pendingOf(address(account)).executeAfter, 0);

        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), ATTACKER_KEY, EmailRecoveryModule.DropReason.ModuleChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), key0);
    }

    /// The same module may be set again only with a fresh configuration, which clears the pending
    /// change and invalidates emails already written.
    function test_ResettingSameModuleRequiresConfigure() public {
        Email memory written = email(account, NEW_KEY);
        submit(email(account, ATTACKER_KEY));
        uint64 epoch = account.moduleEpoch();
        uint64 nonce = module.configOf(address(account)).nonce;

        vm.prank(address(account));
        vm.expectRevert(HashSigAccount.ModuleNotConfigured.selector);
        account.setRecoveryModule(address(module), "");

        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(module), _configure()))
        );
        assertEq(account.moduleEpoch(), epoch + 1);
        assertEq(module.configOf(address(account)).nonce, nonce + 1);
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
        submitReverts(written, bytes4(keccak256("InvalidProof()")));
    }

    /// A configuration from an earlier module epoch is stale: requests are refused, and a pending
    /// change is dropped, until the account configures again.
    function test_StaleEpochRefusedAndDropped() public {
        submit(email(account, ATTACKER_KEY));
        uint64 epoch = account.moduleEpoch();
        vm.mockCall(
            address(account), abi.encodeCall(IRecoverableAccount.moduleEpoch, ()), abi.encode(epoch + 1)
        );
        assertFalse(module.isConfigured(address(account)));
        submitReverts(email(account, NEW_KEY), EmailRecoveryModule.NotConfigured.selector);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), ATTACKER_KEY, EmailRecoveryModule.DropReason.ModuleChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), key0);
    }

    // ---------------------------------------------------------------- accounts nobody controls

    function test_FactoryRefusesAccountsWithoutAuthority() public {
        vm.expectRevert(HashSigAccount.NoAuthority.selector);
        factory.createAccount(bytes32(0), address(0), "", "none");
        vm.expectRevert(HashSigAccount.ModuleNotConfigured.selector);
        factory.createAccount(bytes32(0), address(module), "", "unconfigured");
        vm.expectRevert(HashSigAccount.ModuleNotConfigured.selector);
        factory.createAccount(key0, address(module), "", "unconfigured-with-key");
        // A key alone, or a configured module alone (enrolment by email), is enough.
        factory.createAccount(key0, address(0), "", "key-only");
        factory.createAccount(bytes32(0), address(module), _configure(), "email-only");
    }

    // ---------------------------------------------------------------- slot restrictions

    function _newSelectorKey() internal returns (bytes memory evil) {
        evil = fakeModulus("governance-key");
        (bytes32 evilSlot,) = registry.proposeKey(DOMAIN, "evil", evil);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(evilSlot);
    }

    function _emailUnder(bytes memory selector, bytes memory modulus) internal view returns (Email memory e) {
        e = email(account, ATTACKER_KEY);
        e.selector = selector;
        e.modulus = modulus;
    }

    /// An account that overrides its slot does not accept a selector governance adds later.
    function test_OverrideRefusesNewSelector() public {
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, keccak256(modulus1))
            )
        );
        bytes memory evil = _newSelectorKey();
        submitReverts(_emailUnder("evil", evil), DkimKeyRegistry.SlotNotAllowed.selector);
        // Its own slot still works.
        submit(email(account, NEW_KEY));
    }

    function test_PinRefusesNewSelector() public {
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Pinned, keccak256(modulus1))
            )
        );
        bytes memory evil = _newSelectorKey();
        submitReverts(_emailUnder("evil", evil), DkimKeyRegistry.SlotNotAllowed.selector);
        // Back to the registry's keys: every slot is accepted again.
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Registry, bytes32(0)))
        );
        assertEq(registry.restrictedSlots(address(account)), 0);
        submit(_emailUnder("evil", evil));
    }

    /// Switching to an override mid-timelock: a different key drops the pending change; the same
    /// key keeps it.
    function test_OverrideMidTimelock() public {
        submit(email(account, NEW_KEY));
        bytes32 own = registry.storeKey(modulus2);
        exec(
            account,
            key0,
            address(registry),
            abi.encodeCall(DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, own))
        );
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), NEW_KEY, EmailRecoveryModule.DropReason.DkimKeyChanged
        );
        module.execute(address(account));
        assertEq(account.signerKey(), key0);

        HashSigAccount b = newAccount(key0, "same-override");
        submit(email(b, NEW_KEY));
        exec(
            b,
            key0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, keccak256(modulus1))
            )
        );
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(b));
        assertEq(b.signerKey(), NEW_KEY);
    }

    // ---------------------------------------------------------------- rotations against requests

    /// A rotation that would activate before the request's timelock ends refuses the request, so
    /// nobody can time the permissionless activation to kill it.
    function test_RotationDueBeforeTimelockRefusesRequest() public {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        submitReverts(email(account, NEW_KEY), EmailRecoveryModule.KeyRotationPending.selector);
        // Due but not yet activated: still refused until someone activates it.
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        submitReverts(email(account, NEW_KEY), EmailRecoveryModule.KeyRotationPending.selector);
        registry.activateKey(slotId);
        Email memory e = email(account, NEW_KEY);
        e.modulus = modulus2;
        submit(e);
    }

    function test_RotationDueAfterTimelockAllowsRequest() public {
        HashSigAccount slow = factory.createAccount(
            key0, address(module), abi.encodeCall(EmailRecoveryModule.configure, (commitment, 1 days)), "slow"
        );
        // Proposed now, due in GOV_DELAY (2 days); the request's timelock ends in 1 day.
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        submit(email(slow, NEW_KEY));
        vm.warp(vm.getBlockTimestamp() + 1 days);
        module.execute(address(slow));
        assertEq(slow.signerKey(), NEW_KEY);
    }

    function test_RevokedOrOverriddenRotationDoesNotBlock() public {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        registry.revokeKey(keccak256(modulus2));
        submit(email(account, NEW_KEY));

        HashSigAccount b = newAccount(key0, "override-rotation");
        registry.proposeKey(DOMAIN, SELECTOR, fakeModulus("key-3"));
        exec(
            b,
            key0,
            address(registry),
            abi.encodeCall(
                DkimKeyRegistry.setPolicy, (slotId, DkimKeyRegistry.Mode.Override, keccak256(modulus1))
            )
        );
        submit(email(b, NEW_KEY));
    }
}
