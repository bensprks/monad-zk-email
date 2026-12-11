// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimKeyRegistry} from "../src/DkimKeyRegistry.sol";
import {DkimNames} from "../src/lib/DkimNames.sol";
import {KeyStore} from "../src/lib/KeyStore.sol";
import {Base} from "./Base.t.sol";

contract KeyStoreHarness {
    function write(bytes memory modulus) external returns (address) {
        return KeyStore.write(modulus);
    }

    function read(address pointer) external view returns (bytes memory) {
        return KeyStore.read(pointer);
    }
}

contract DkimKeyRegistryTest is Base {
    function test_ConstructorRejectsZeroGovernanceAndBadDelay() public {
        vm.expectRevert(DkimKeyRegistry.ZeroGovernance.selector);
        new DkimKeyRegistry(address(0), GOV_DELAY);
        vm.expectRevert(DkimKeyRegistry.InvalidGovernanceDelay.selector);
        new DkimKeyRegistry(address(this), 0);
        vm.expectRevert(DkimKeyRegistry.InvalidGovernanceDelay.selector);
        new DkimKeyRegistry(address(this), 1 days - 1);
        vm.expectRevert(DkimKeyRegistry.InvalidGovernanceDelay.selector);
        new DkimKeyRegistry(address(this), 30 days + 1);
        new DkimKeyRegistry(address(this), 1 days);
        new DkimKeyRegistry(address(this), 30 days);
    }

    function test_KeyStoreWriteRequiresExactLength() public {
        KeyStoreHarness h = new KeyStoreHarness();
        vm.expectRevert(KeyStore.BadModulusLength.selector);
        h.write(new bytes(255));
        vm.expectRevert(KeyStore.BadModulusLength.selector);
        h.write(new bytes(257));
        address ptr = h.write(modulus1);
        assertEq(h.read(ptr), modulus1);
        assertEq(ptr.code.length, 257);
        assertEq(uint8(ptr.code[0]), 0);
    }

    address internal constant ACCOUNT = address(0xA11CE);

    function test_ActiveKeyResolves() public view {
        (bytes32 keyHash, address pointer) = registry.resolve(ACCOUNT, slotId);
        assertEq(keyHash, keccak256(modulus1));
        assertEq(pointer.code, bytes.concat(hex"00", modulus1));
        assertEq(registry.modulusOf(keyHash), modulus1);
    }

    function test_ProposalWaitsForTimelock() public {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.expectRevert(DkimKeyRegistry.TimelockActive.selector);
        registry.activateKey(slotId);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY - 1);
        vm.expectRevert(DkimKeyRegistry.TimelockActive.selector);
        registry.activateKey(slotId);
        (bytes32 still,) = registry.resolve(ACCOUNT, slotId);
        assertEq(still, keccak256(modulus1));

        vm.warp(vm.getBlockTimestamp() + 1);
        vm.prank(address(0xD00D)); // anyone may activate
        registry.activateKey(slotId);
        (bytes32 now_,) = registry.resolve(ACCOUNT, slotId);
        assertEq(now_, keccak256(modulus2));
    }

    function test_CancelProposal() public {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        registry.cancelProposal(slotId);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        vm.expectRevert(DkimKeyRegistry.NoProposal.selector);
        registry.activateKey(slotId);
    }

    function test_OnlyGovernance() public {
        vm.startPrank(address(0xBAD));
        vm.expectRevert(DkimKeyRegistry.NotGovernance.selector);
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.expectRevert(DkimKeyRegistry.NotGovernance.selector);
        registry.revokeKey(keccak256(modulus1));
        vm.expectRevert(DkimKeyRegistry.NotGovernance.selector);
        registry.cancelProposal(slotId);
        vm.stopPrank();
    }

    function test_GovernanceTransferIsTwoStep() public {
        registry.transferGovernance(address(0xB0B));
        assertEq(registry.governance(), address(this));
        vm.expectRevert(DkimKeyRegistry.NotPendingGovernance.selector);
        registry.acceptGovernance();
        vm.prank(address(0xB0B));
        registry.acceptGovernance();
        assertEq(registry.governance(), address(0xB0B));
    }

    // ---------------------------------------------------------------- key validation

    function test_RejectsShortKeys() public {
        // 1024-bit key.
        bytes memory k1024 = new bytes(128);
        k1024[0] = 0x80;
        k1024[127] = 0x01;
        vm.expectRevert(DkimKeyRegistry.KeyTooShort.selector);
        registry.storeKey(k1024);

        // 256 bytes but only 2047 significant bits.
        bytes memory k2047 = fakeModulus("short");
        k2047[0] = 0x7f;
        vm.expectRevert(DkimKeyRegistry.KeyTooShort.selector);
        registry.storeKey(k2047);
    }

    function test_RejectsLargerKeys() public {
        bytes memory k3072 = new bytes(384);
        k3072[0] = 0x80;
        k3072[383] = 0x01;
        vm.expectRevert(DkimKeyRegistry.UnsupportedKeySize.selector);
        registry.storeKey(k3072);
    }

    function test_RejectsEvenModulus() public {
        bytes memory even = fakeModulus("even");
        even[255] = even[255] & 0xfe;
        vm.expectRevert(DkimKeyRegistry.EvenModulus.selector);
        registry.storeKey(even);
    }

    function test_RejectsNonCanonicalNames() public {
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        registry.proposeKey("Example.com", SELECTOR, modulus2);
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        registry.proposeKey(DOMAIN, "", modulus2);
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        registry.proposeKey(new bytes(64), SELECTOR, modulus2);
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        registry.proposeKey("exa mple.com", SELECTOR, modulus2);
    }

    function test_StoreKeyIsIdempotent() public {
        bytes32 a = registry.storeKey(modulus2);
        address p = registry.keyInfo(a).pointer;
        assertEq(registry.storeKey(modulus2), a);
        assertEq(registry.keyInfo(a).pointer, p);
    }

    // ---------------------------------------------------------------- revocation

    function test_RevocationIsImmediateAndGlobal() public {
        bytes32 k = keccak256(modulus1);
        // Also used as an account override.
        vm.prank(ACCOUNT);
        registry.setPolicy(keccak256("other-slot"), DkimKeyRegistry.Mode.Override, k);

        registry.revokeKey(k);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        registry.resolve(address(0xB0B), slotId);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        registry.resolve(ACCOUNT, keccak256("other-slot"));

        // A revoked key can be neither re-proposed nor activated.
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        registry.proposeKey(DOMAIN, SELECTOR, modulus1);
    }

    function test_RevokedProposalCannotActivate() public {
        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        registry.revokeKey(keccak256(modulus2));
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        registry.activateKey(slotId);
    }

    // ---------------------------------------------------------------- account policy

    function test_PinAndOverride() public {
        bytes32 k1 = keccak256(modulus1);
        bytes32 k2 = registry.storeKey(modulus2);

        vm.prank(ACCOUNT);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Pinned, k1);
        (bytes32 r,) = registry.resolve(ACCOUNT, slotId);
        assertEq(r, k1);

        registry.proposeKey(DOMAIN, SELECTOR, modulus2);
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.expectRevert(DkimKeyRegistry.PinMismatch.selector);
        registry.resolve(ACCOUNT, slotId);
        // Other accounts follow the registry.
        (r,) = registry.resolve(address(0xB0B), slotId);
        assertEq(r, k2);

        vm.prank(ACCOUNT);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Override, k1);
        (r,) = registry.resolve(ACCOUNT, slotId);
        assertEq(r, k1);

        vm.prank(ACCOUNT);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Registry, bytes32(0));
        (r,) = registry.resolve(ACCOUNT, slotId);
        assertEq(r, k2);
    }

    function test_PolicyRequiresStoredUnrevokedKey() public {
        vm.startPrank(ACCOUNT);
        vm.expectRevert(DkimKeyRegistry.UnknownKey.selector);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Override, keccak256("nothing"));
        vm.expectRevert(DkimKeyRegistry.UnknownKey.selector);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Registry, keccak256(modulus1));
        vm.stopPrank();
        registry.revokeKey(keccak256(modulus1));
        vm.prank(ACCOUNT);
        vm.expectRevert(DkimKeyRegistry.KeyIsRevoked.selector);
        registry.setPolicy(slotId, DkimKeyRegistry.Mode.Pinned, keccak256(modulus1));
    }
}
