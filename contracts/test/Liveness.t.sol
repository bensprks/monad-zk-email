// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {Base} from "./Base.t.sol";

/// @notice An account whose key is lost must stay recoverable by a valid email, whatever happened
///         to an earlier request (DKIM key rotated or revoked, module toggled, request left unexecuted).
contract LivenessTest is Base {
    bytes32 internal constant LOST = keccak256("lost-key");
    bytes32 internal constant KEY1 = keccak256("pq-key-1");
    bytes32 internal constant KEY2 = keccak256("pq-key-2");

    function _rotateDkimKey() internal {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
    }

    function _recoverWithFreshEmail(HashSigAccount account, bytes32 newKey) internal {
        Email memory e = email(account, newKey);
        e.modulus = modulus2;
        submit(e);
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);
        module.execute(address(account));
        assertEq(account.signerKey(), newKey);
    }

    /// Governance revokes the DKIM key while a recovery waits out its timelock.
    function test_RevocationMidTimelockDoesNotWedgeAccount() public {
        HashSigAccount account = newAccount(LOST, "revoke");
        submit(email(account, KEY1));
        registry.revokeKey(keccak256(modulus1));
        _rotateDkimKey();
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY);

        module.execute(address(account)); // drops the stale request instead of reverting
        assertEq(account.signerKey(), LOST);
        assertEq(module.pendingOf(address(account)).executeAfter, 0);
        _recoverWithFreshEmail(account, KEY2);
    }

    /// Governance rotates the DKIM key mid-timelock; a new email replaces the dead request at once.
    function test_RotationMidTimelockLetsNewRequestReplaceStaleOne() public {
        HashSigAccount account = newAccount(LOST, "rotate");
        submit(email(account, KEY1));
        _rotateDkimKey();
        _recoverWithFreshEmail(account, KEY2);
    }

    /// A request nobody executes in its window expires, and a new email replaces it.
    function test_ExpiredRequestIsDroppedAndReplaced() public {
        HashSigAccount account = newAccount(LOST, "expire");
        submit(email(account, KEY1));
        EmailRecoveryModule.Pending memory p = module.pendingOf(address(account));
        vm.warp(uint256(p.expiresAt) + 1);
        // A fresh email may replace it before anyone calls execute.
        Email memory e = email(account, KEY2);
        submit(e);
        assertEq(module.pendingOf(address(account)).newKey, KEY2);

        // And execute drops an expired request rather than applying it.
        p = module.pendingOf(address(account));
        vm.warp(uint256(p.expiresAt) + 1);
        vm.expectEmit(address(module));
        emit EmailRecoveryModule.KeyChangeDropped(
            address(account), KEY2, EmailRecoveryModule.DropReason.Expired
        );
        module.execute(address(account));
        assertEq(account.signerKey(), LOST);
    }

    /// Inside its window, a live request still blocks a second one.
    function test_LiveRequestStillBlocksReplacement() public {
        HashSigAccount account = newAccount(LOST, "live");
        submit(email(account, KEY1));
        vm.warp(vm.getBlockTimestamp() + RECOVERY_DELAY + module.EXECUTION_WINDOW());
        submitReverts(email(account, KEY2), EmailRecoveryModule.RequestPending.selector);
        module.execute(address(account));
        assertEq(account.signerKey(), KEY1);
    }

    /// Removing the module also invalidates emails written before, via the nonce. Re-enabling it
    /// requires configuring again.
    function test_RemovingModuleAdvancesNonce() public {
        bytes32 key0 = pqKey("pq-key-0");
        HashSigAccount account = newAccount(key0, "nonce");
        Email memory old = email(account, KEY1);
        uint64 nonce = module.configOf(address(account)).nonce;
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        assertEq(module.configOf(address(account)).nonce, nonce + 1);
        PackedUserOperation memory reenable = signedOp(
            account,
            key0,
            abi.encodeCall(
                HashSigAccount.execute,
                (address(account), 0, abi.encodeCall(HashSigAccount.setRecoveryModule, (address(module), "")))
            )
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                MockEntryPoint.ExecutionFailed.selector,
                abi.encodeWithSelector(HashSigAccount.ModuleNotConfigured.selector)
            )
        );
        entryPoint.handleOp(reenable);
        _reenable(account, key0);
        submitReverts(old, bytes4(keccak256("InvalidProof()")));
    }

    function _reenable(HashSigAccount account, bytes32 key) internal {
        exec(
            account,
            key,
            address(account),
            abi.encodeCall(
                HashSigAccount.setRecoveryModule,
                (address(module), abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY)))
            )
        );
    }

    /// A module that reverts in the removal hook cannot block its removal.
    function test_RevertingModuleCannotBlockRemoval() public {
        bytes32 key0 = pqKey("pq-key-0");
        HashSigAccount account = newAccount(key0, "revert-hook");
        RevertingModule bad = new RevertingModule();
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(bad), ""))
        );
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        assertEq(account.recoveryModule(), address(0));
    }

    /// Disabling the module without a veto, then re-enabling it, must not revive the old request.
    function test_DisableReenableClearsPendingRequest() public {
        bytes32 key0 = pqKey("pq-key-0");
        HashSigAccount account = newAccount(key0, "toggle");
        submit(email(account, KEY1));
        exec(
            account,
            key0,
            address(account),
            abi.encodeCall(HashSigAccount.setRecoveryModule, (address(0), ""))
        );
        vm.warp(vm.getBlockTimestamp() + 30 days);
        _reenable(account, key0);
        vm.expectRevert(EmailRecoveryModule.NoPendingRequest.selector);
        module.execute(address(account));
        assertEq(account.signerKey(), key0);
    }
}

/// @dev Reports every account configured and reverts in its removal hook.
contract RevertingModule {
    function isConfigured(address) external pure returns (bool) {
        return true;
    }

    fallback() external {
        revert("no");
    }
}
