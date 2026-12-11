// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {Exec} from "../lib/Exec.sol";

import {DkimKeyRegistry} from "../../src/DkimKeyRegistry.sol";
import {EmailRecoveryModule} from "../../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../../src/HashSigAccountFactory.sol";
import {PackedUserOperation} from "../../src/interfaces/IAccount.sol";
import {DkimNames} from "../../src/lib/DkimNames.sol";
import {DkimPublicInputs} from "../../src/lib/DkimPublicInputs.sol";

import {MockDkimVerifier} from "../mocks/MockDkimVerifier.sol";
import {MockEntryPoint} from "../mocks/MockEntryPoint.sol";
import {MockSig} from "../lib/MockSig.sol";
import {MockLeanSphincsVerifier} from "../mocks/MockLeanSphincsVerifier.sol";

/// @notice Shared deployment and the email/user-operation helpers the handler and the invariant use.
abstract contract RecoveryWorld is Test {
    bytes internal constant DOMAIN = "example.com";
    bytes internal constant SELECTOR = "s2026";
    uint64 internal constant GOV_DELAY = 2 days;
    uint64 internal constant RECOVERY_DELAY = 3 days;
    bytes32 internal constant COMMITMENT = keccak256("alice@example.com");

    DkimKeyRegistry public registry;
    EmailRecoveryModule public module;
    MockEntryPoint public entryPoint;
    HashSigAccount public account;
    bytes32 public slotId;

    uint256 internal _emails;

    function fakeModulus(uint256 seed) internal pure returns (bytes memory m) {
        m = new bytes(256);
        for (uint256 i = 0; i < 8; ++i) {
            bytes32 w = keccak256(abi.encode("modulus", seed, i));
            for (uint256 j = 0; j < 32; ++j) {
                m[32 * i + j] = w[j];
            }
        }
        m[0] = m[0] | 0x80;
        m[255] = m[255] | 0x01;
    }

    /// @notice Sends a fresh, honestly proved email for `newKey` under whatever key the account accepts.
    function sendEmail(bytes32 newKey) internal {
        (, address pointer) = registry.resolve(address(account), slotId);
        bytes memory modulus = new bytes(256);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(modulus, 0x20), 1, 256)
        }
        EmailRecoveryModule.Request memory r = EmailRecoveryModule.Request({
            account: address(account),
            domain: DOMAIN,
            selector: SELECTOR,
            newKey: newKey,
            // forge-lint: disable-next-line(unsafe-typecast)
            expiry: uint64(vm.getBlockTimestamp() + 7 days),
            nullifier: keccak256(abi.encode("email", address(this), ++_emails))
        });
        uint32[] memory inputs = DkimPublicInputs.encode(
            DkimPublicInputs.Statement({
                modulus: modulus,
                domain: DOMAIN,
                selector: SELECTOR,
                commitment: COMMITMENT,
                commandHash: DkimPublicInputs.commandHash(
                    newKey,
                    address(account),
                    block.chainid,
                    module.configOf(address(account)).nonce,
                    r.expiry,
                    address(module)
                ),
                nullifier: r.nullifier
            })
        );
        module.request(r, abi.encodePacked(keccak256(abi.encodePacked(inputs))));
    }

    /// @notice Runs `data` on the account itself through the EntryPoint, signed by the owner's key.
    function ownerCall(bytes memory data) internal {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.callData = Exec.one(address(account), 0, data);
        (bytes32 P, bytes32 root) = MockSig.publicKey("owner-key");
        op.signature = MockSig.sign(P, root, entryPoint.getUserOpHash(op));
        entryPoint.handleOp(op);
    }
}

/// @notice Random sequences of governance, owner and relayer actions.
contract RecoveryHandler is RecoveryWorld {
    bytes32 public immutable ownerKey;
    bool public keyLost;
    uint256 internal _keys = 2;

    /// @dev `setAccount` follows once the account exists.
    constructor(DkimKeyRegistry registry_, EmailRecoveryModule module_, MockEntryPoint entryPoint_) {
        registry = registry_;
        module = module_;
        entryPoint = entryPoint_;
        (bytes32 P, bytes32 root) = MockSig.publicKey("owner-key");
        ownerKey = MockSig.commitment(P, root);
        slotId = DkimNames.slotId(DOMAIN, SELECTOR);
    }

    function setAccount(HashSigAccount account_) external {
        require(address(account) == address(0));
        account = account_;
    }

    function _ownerCanSign() internal view returns (bool) {
        return !keyLost && account.signerKey() == ownerKey;
    }

    // ---- time

    function warp(uint32 seconds_) external {
        vm.warp(vm.getBlockTimestamp() + bound(seconds_, 1 hours, 40 days));
    }

    // ---- governance (this handler is the registry's governance)

    function proposeKey() external {
        registry.proposeKey(DOMAIN, SELECTOR, fakeModulus(++_keys));
    }

    function activateKey() external {
        try registry.activateKey(slotId) {} catch {}
    }

    function revokeActiveKey() external {
        bytes32 k = registry.slot(slotId).activeKey;
        if (k != bytes32(0)) registry.revokeKey(k);
    }

    // ---- relayer: honest emails and execution

    function request(uint256 keySeed) external {
        bytes32 newKey = keccak256(abi.encode("new-key", bound(keySeed, 1, 3)));
        try this.sendEmailExternal(newKey) {} catch {}
    }

    function sendEmailExternal(bytes32 newKey) external {
        require(msg.sender == address(this));
        sendEmail(newKey);
    }

    function execute() external {
        try module.execute(address(account)) {} catch {}
    }

    // ---- owner, while it still holds its key

    function loseKey() external {
        keyLost = true;
    }

    function veto() external {
        if (!_ownerCanSign()) return;
        try this.ownerCallExternal(
            Exec.one(address(module), 0, abi.encodeCall(EmailRecoveryModule.veto, ()))
        ) {}
            catch {}
    }

    function toggleModule() external {
        if (!_ownerCanSign()) return;
        // Re-enabling requires configuring again; removing takes no init.
        bool enable = account.recoveryModule() == address(0);
        bytes memory init =
            enable ? abi.encodeCall(EmailRecoveryModule.configure, (COMMITMENT, RECOVERY_DELAY)) : bytes("");
        address next = enable ? address(module) : address(0);
        try this.ownerCallExternal(abi.encodeCall(HashSigAccount.setRecoveryModule, (next, init))) {} catch {}
    }

    function ownerCallExternal(bytes memory data) external {
        require(msg.sender == address(this));
        // `data` is a call on the account; ownerCall wraps it in account.execute(account, ...).
        ownerCall(data);
    }
}

/// @notice Liveness: an account whose key is lost, with email recovery enabled and the registry
///         serving the slot an unrevoked key, can always be recovered by a fresh valid email.
contract RecoveryInvariantsTest is RecoveryWorld {
    RecoveryHandler internal handler;
    bytes32 internal constant FRESH_KEY = keccak256("fresh-key");

    function setUp() public {
        vm.chainId(143);
        vm.warp(1_800_000_000);
        entryPoint = new MockEntryPoint();
        MockDkimVerifier dkimVerifier = new MockDkimVerifier();

        registry = new DkimKeyRegistry(address(this), GOV_DELAY);
        module = new EmailRecoveryModule(dkimVerifier, registry);
        HashSigAccountFactory factory = new HashSigAccountFactory(
            new HashSigAccount(IEntryPoint(address(entryPoint)), address(new MockLeanSphincsVerifier()))
        );
        handler = new RecoveryHandler(registry, module, entryPoint);
        account = factory.createAccount(
            handler.ownerKey(),
            address(module),
            abi.encodeCall(EmailRecoveryModule.configure, (COMMITMENT, RECOVERY_DELAY)),
            "inv"
        );
        handler.setAccount(account);
        slotId = DkimNames.slotId(DOMAIN, SELECTOR);

        // The handler acts as the registry's governance.
        registry.transferGovernance(address(handler));
        address handlerAddr = address(handler);
        vm.startPrank(handlerAddr);
        registry.acceptGovernance();
        registry.proposeKey(DOMAIN, SELECTOR, fakeModulus(1));
        vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
        registry.activateKey(slotId);
        vm.stopPrank();

        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[](9);
        selectors[0] = RecoveryHandler.warp.selector;
        selectors[1] = RecoveryHandler.proposeKey.selector;
        selectors[2] = RecoveryHandler.activateKey.selector;
        selectors[3] = RecoveryHandler.revokeActiveKey.selector;
        selectors[4] = RecoveryHandler.request.selector;
        selectors[5] = RecoveryHandler.execute.selector;
        selectors[6] = RecoveryHandler.loseKey.selector;
        selectors[7] = RecoveryHandler.veto.selector;
        selectors[8] = RecoveryHandler.toggleModule.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    function invariant_lostKeyAccountIsNeverWedged() public {
        // Out of scope: the owner turned email recovery off before losing the key.
        if (account.recoveryModule() != address(module)) return;
        uint256 snap = vm.snapshotState();

        // Governance eventually serves the slot an unrevoked key.
        bool served;
        try registry.resolve(address(account), slotId) {
            served = true;
        } catch {}
        if (!served) {
            vm.startPrank(address(handler));
            registry.proposeKey(DOMAIN, SELECTOR, fakeModulus(uint256(keccak256("rescue-key"))));
            vm.warp(vm.getBlockTimestamp() + GOV_DELAY);
            registry.activateKey(slotId);
            vm.stopPrank();
        }

        // Let any earlier request run out, then recover with a fresh email.
        vm.warp(vm.getBlockTimestamp() + 120 days);
        // A due rotation blocks requests until someone (anyone) activates it.
        try registry.activateKey(slotId) {} catch {}
        try module.execute(address(account)) {} catch {}
        sendEmail(FRESH_KEY);
        vm.warp(vm.getBlockTimestamp() + module.configOf(address(account)).delay);
        module.execute(address(account));
        assertEq(account.signerKey(), FRESH_KEY);

        vm.revertToState(snap);
    }
}
