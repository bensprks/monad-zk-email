// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimNames} from "./lib/DkimNames.sol";
import {KeyStore} from "./lib/KeyStore.sol";

/// @title DkimKeyRegistry
/// @notice Maps a DKIM (domain, selector) slot to an RSA-2048 public key (exponent 65537).
/// @dev Trust model:
///      - Governance adds or rotates the key of a slot through a timelock. Anyone may activate a
///        proposal once its delay has passed, so activation needs no further trust.
///      - Governance revokes a key at once, everywhere. Revocation only removes authority.
///      - Each account may pin a slot to the key it expects (a governance rotation then stops that
///        account's email recovery until it re-pins) or override the slot with a key of its own
///        choosing (governance rotations no longer affect it; revocation still does).
///      - An account that pins or overrides any slot accepts only the slots it has a pin or override
///        for. Every other slot is refused for it, including a selector governance adds later, so a
///        new selector cannot bypass the pin.
///      Keys are identified by `keyHash = keccak256(modulus)`. A modulus is stored once, as the code
///      of a data contract, so a verifier can read it and split it into 187 limbs of 11 bits.
contract DkimKeyRegistry {
    /// @notice How an account resolves a slot.
    enum Mode {
        Registry, // Use the slot's active key.
        Pinned, // Use the slot's active key only while it equals `keyHash`.
        Override // Use `keyHash`, whatever the slot holds.
    }

    struct Slot {
        bytes32 activeKey;
        bytes32 pendingKey;
        uint64 activatesAt;
    }

    struct Policy {
        Mode mode;
        bytes32 keyHash;
    }

    struct Key {
        address pointer;
        bool revoked;
    }

    /// @notice Bounds of `governanceDelay`. The lower bound is the recovery module's shortest
    ///         timelock, so observers have at least that long to react to a proposal.
    uint64 public constant MIN_GOVERNANCE_DELAY = 1 days;
    uint64 public constant MAX_GOVERNANCE_DELAY = 30 days;

    /// @notice Delay between a governance proposal and its activation.
    uint64 public immutable governanceDelay;
    address public governance;
    address public pendingGovernance;

    mapping(bytes32 slotId => Slot) internal _slots;
    mapping(bytes32 keyHash => Key) internal _keys;
    mapping(address account => mapping(bytes32 slotId => Policy)) internal _policies;
    /// @notice Number of slots `account` pins or overrides. Nonzero: it accepts only those slots.
    mapping(address account => uint256) public restrictedSlots;

    event KeyStored(bytes32 indexed keyHash, address pointer);
    event KeyProposed(
        bytes32 indexed slotId, bytes domain, bytes selector, bytes32 keyHash, uint64 activatesAt
    );
    event KeyActivated(bytes32 indexed slotId, bytes32 keyHash);
    event ProposalCancelled(bytes32 indexed slotId, bytes32 keyHash);
    event KeyRevoked(bytes32 indexed keyHash);
    event PolicySet(address indexed account, bytes32 indexed slotId, Mode mode, bytes32 keyHash);
    event GovernanceTransferStarted(address indexed from, address indexed to);
    event GovernanceTransferred(address indexed from, address indexed to);

    error NotGovernance();
    error NotPendingGovernance();
    error KeyTooShort();
    error UnsupportedKeySize();
    error EvenModulus();
    error UnknownKey();
    error KeyIsRevoked();
    error NoProposal();
    error TimelockActive();
    error NoActiveKey();
    error PinMismatch();
    error InvalidGovernanceDelay();
    error SlotNotAllowed();
    error ZeroGovernance();

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance();
        _;
    }

    constructor(address governance_, uint64 governanceDelay_) {
        if (governanceDelay_ < MIN_GOVERNANCE_DELAY || governanceDelay_ > MAX_GOVERNANCE_DELAY) {
            revert InvalidGovernanceDelay();
        }
        if (governance_ == address(0)) revert ZeroGovernance();
        governance = governance_;
        governanceDelay = governanceDelay_;
        emit GovernanceTransferred(address(0), governance_);
    }

    // ---------------------------------------------------------------- key material

    /// @notice Stores an RSA-2048 modulus (big-endian, exactly 2048 bits, odd) and returns its hash.
    ///         Permissionless: storing a key grants it no authority.
    function storeKey(bytes calldata modulus) public returns (bytes32 keyHash) {
        _checkModulus(modulus);
        keyHash = keccak256(modulus);
        if (_keys[keyHash].pointer == address(0)) {
            address pointer = KeyStore.write(modulus);
            _keys[keyHash].pointer = pointer;
            // The only external call is the CREATE of the data contract, whose initcode is fixed.
            // forge-lint: disable-next-line(reentrancy-events)
            emit KeyStored(keyHash, pointer);
        }
    }

    /// @notice The modulus behind `keyHash`.
    function modulusOf(bytes32 keyHash) public view returns (bytes memory) {
        address pointer = _keys[keyHash].pointer;
        if (pointer == address(0)) revert UnknownKey();
        return KeyStore.read(pointer);
    }

    function keyInfo(bytes32 keyHash) external view returns (Key memory) {
        return _keys[keyHash];
    }

    // ---------------------------------------------------------------- governance

    /// @notice Proposes `modulus` as the key of (domain, selector), active after `governanceDelay`.
    ///         Replaces any earlier proposal for the slot.
    function proposeKey(bytes calldata domain, bytes calldata selector, bytes calldata modulus)
        external
        onlyGovernance
        returns (bytes32 slotId, bytes32 keyHash)
    {
        slotId = DkimNames.slotId(domain, selector);
        keyHash = storeKey(modulus);
        if (_keys[keyHash].revoked) revert KeyIsRevoked();
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 activatesAt = uint64(block.timestamp) + governanceDelay;
        Slot storage s = _slots[slotId];
        s.pendingKey = keyHash;
        s.activatesAt = activatesAt;
        // forge-lint: disable-next-line(reentrancy-events)
        emit KeyProposed(slotId, domain, selector, keyHash, activatesAt);
    }

    /// @notice Activates the slot's proposal once its delay has passed. Anyone may call.
    function activateKey(bytes32 slotId) external {
        Slot storage s = _slots[slotId];
        bytes32 keyHash = s.pendingKey;
        if (keyHash == bytes32(0)) revert NoProposal();
        if (block.timestamp < s.activatesAt) revert TimelockActive();
        if (_keys[keyHash].revoked) revert KeyIsRevoked();
        s.activeKey = keyHash;
        s.pendingKey = bytes32(0);
        s.activatesAt = 0;
        emit KeyActivated(slotId, keyHash);
    }

    function cancelProposal(bytes32 slotId) external onlyGovernance {
        Slot storage s = _slots[slotId];
        bytes32 keyHash = s.pendingKey;
        if (keyHash == bytes32(0)) revert NoProposal();
        s.pendingKey = bytes32(0);
        s.activatesAt = 0;
        emit ProposalCancelled(slotId, keyHash);
    }

    /// @notice Revokes a key in every slot and every account policy, at once and for good.
    function revokeKey(bytes32 keyHash) external onlyGovernance {
        Key storage k = _keys[keyHash];
        if (k.pointer == address(0)) revert UnknownKey();
        k.revoked = true;
        emit KeyRevoked(keyHash);
    }

    function transferGovernance(address to) external onlyGovernance {
        // forge-lint: disable-next-line(missing-events-access-control)
        pendingGovernance = to;
        emit GovernanceTransferStarted(governance, to);
    }

    function acceptGovernance() external {
        if (msg.sender != pendingGovernance) revert NotPendingGovernance();
        emit GovernanceTransferred(governance, msg.sender);
        governance = msg.sender;
        // forge-lint: disable-next-line(missing-events-access-control)
        pendingGovernance = address(0);
    }

    function slot(bytes32 slotId) external view returns (Slot memory) {
        return _slots[slotId];
    }

    // ---------------------------------------------------------------- per-account policy

    /// @notice Sets how the calling account resolves `slotId`. `keyHash` must be zero for
    ///         `Mode.Registry` and a stored, unrevoked key otherwise. While the account pins or
    ///         overrides any slot, it accepts no slot without a pin or override.
    function setPolicy(bytes32 slotId, Mode mode, bytes32 keyHash) external {
        bool was = _policies[msg.sender][slotId].mode != Mode.Registry;
        bool restricted = mode != Mode.Registry;
        if (restricted && !was) ++restrictedSlots[msg.sender];
        else if (was && !restricted) --restrictedSlots[msg.sender];
        if (mode == Mode.Registry) {
            if (keyHash != bytes32(0)) revert UnknownKey();
            delete _policies[msg.sender][slotId];
        } else {
            Key storage k = _keys[keyHash];
            if (k.pointer == address(0)) revert UnknownKey();
            if (k.revoked) revert KeyIsRevoked();
            _policies[msg.sender][slotId] = Policy(mode, keyHash);
        }
        emit PolicySet(msg.sender, slotId, mode, keyHash);
    }

    function policyOf(address account, bytes32 slotId) external view returns (Policy memory) {
        return _policies[account][slotId];
    }

    /// @notice The key `account` accepts for `slotId` now, and the data contract holding it.
    ///         Reverts if there is none, it is revoked, a pin no longer matches, or the account
    ///         restricts itself to other slots.
    function resolve(address account, bytes32 slotId) public view returns (bytes32 keyHash, address pointer) {
        (keyHash, pointer,) = _resolve(account, slotId);
    }

    /// @notice `resolve`, and the time from which a pending governance proposal for the slot could
    ///         change the result (`type(uint64).max` if none can; a revoked proposal never activates).
    ///         Revocation can change the result at any time.
    function resolveStable(address account, bytes32 slotId)
        external
        view
        returns (bytes32 keyHash, address pointer, uint64 stableUntil)
    {
        Mode mode;
        (keyHash, pointer, mode) = _resolve(account, slotId);
        stableUntil = type(uint64).max;
        if (mode != Mode.Override) {
            Slot storage s = _slots[slotId];
            bytes32 pending = s.pendingKey;
            if (pending != bytes32(0) && pending != keyHash && !_keys[pending].revoked) {
                stableUntil = s.activatesAt;
            }
        }
    }

    // ---------------------------------------------------------------- internal

    function _resolve(address account, bytes32 slotId)
        private
        view
        returns (bytes32 keyHash, address pointer, Mode mode)
    {
        Policy memory p = _policies[account][slotId];
        mode = p.mode;
        if (mode == Mode.Override) {
            keyHash = p.keyHash;
        } else {
            if (mode == Mode.Registry && restrictedSlots[account] != 0) revert SlotNotAllowed();
            keyHash = _slots[slotId].activeKey;
            if (keyHash == bytes32(0)) revert NoActiveKey();
            if (mode == Mode.Pinned && keyHash != p.keyHash) revert PinMismatch();
        }
        Key memory k = _keys[keyHash];
        if (k.revoked) revert KeyIsRevoked();
        pointer = k.pointer;
    }

    function _checkModulus(bytes calldata modulus) private pure {
        if (modulus.length < KeyStore.MODULUS_BYTES) revert KeyTooShort();
        if (modulus.length > KeyStore.MODULUS_BYTES) revert UnsupportedKeySize();
        // Exactly 2048 bits: the top bit is set. A 256-byte encoding with leading zeros is a short key.
        if (uint8(modulus[0]) < 0x80) revert KeyTooShort();
        if (uint8(modulus[KeyStore.MODULUS_BYTES - 1]) & 1 == 0) revert EvenModulus();
    }
}
