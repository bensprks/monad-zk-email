// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimKeyRegistry} from "./DkimKeyRegistry.sol";
import {IDkimEmailVerifier} from "./interfaces/IDkimEmailVerifier.sol";
import {IRecoverableAccount} from "./interfaces/IAccount.sol";
import {IRecoveryModule} from "./interfaces/IRecoveryModule.sol";
import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";
import {DkimNames} from "./lib/DkimNames.sol";
import {DkimPublicInputs} from "./lib/DkimPublicInputs.sol";
import {KeyStore} from "./lib/KeyStore.sol";

/// @title EmailRecoveryModule
/// @notice Lets a DKIM-signed email from the owner's address enrol or replace an account's
///         post-quantum key, after a timelock that the current key can veto.
/// @dev DKIM keys are RSA-2048, which a quantum adversary could forge. Email is therefore never
///      sufficient on its own: a recovery waits the account's `delay`, during which the current key
///      may call `veto`. An account with no key yet (enrolment) has no veto, so before enrolment it is
///      only as strong as DKIM; its request waits the fixed `ENROL_DELAY` instead, which gives
///      registry governance and observers a window to revoke a compromised DKIM key.
///
///      Enrolment is decided by the account's own report: an account whose `signerKey()` is zero gets
///      `ENROL_DELAY`, as it has no key that could veto. An account implementation that reported zero
///      while holding a key would only shorten its own timelock; `HashSigAccount` never returns to a
///      zero key once it has one.
///
///      Module changes: a configuration belongs to the account's module epoch at `configure` time.
///      Any later module change on the account (removal, replacement or re-enabling, which advance
///      the epoch) makes the configuration stale: `request` refuses it until the account configures
///      again (which advances the nonce), and a change pending from before is dropped by `execute`.
///      This holds even if the account's removal hook (`onModuleRemoved`) never ran.
///
///      Liveness: a pending change that can no longer execute (its DKIM key was rotated away,
///      unpinned or revoked, the account changed its module, or its execution window passed) never
///      blocks the account. `execute` drops it, and `request` replaces it.
///
///      Key rotations: a request is refused while a registry rotation of its slot would activate
///      before the request's timelock ends, so nobody can time the (permissionless) activation to
///      kill it. The email stays valid; it can be submitted once the rotation is active, if its key
///      is still the one the account accepts.
///
///      Flow: the owner sends an email whose Subject is `DkimPublicInputs.command(...)`; anyone
///      submits the proof with `request`; after the delay anyone calls `execute`.
///
///      Replay protection: the command binds chain id, account, module and the account's nonce,
///      which every request and configuration change advances; the proof's nullifier, derived from
///      the signed-header digest, can be used once across all accounts.
contract EmailRecoveryModule is IRecoveryModule {
    struct Config {
        bytes32 emailCommitment;
        uint64 delay;
        uint64 nonce;
        /// The account's `moduleEpoch()` when it configured; a different epoch means stale.
        uint64 epoch;
    }

    /// @dev Three storage slots. `keyPointer` identifies the DKIM key: the registry stores each
    ///      modulus once, so pointer and key hash determine each other.
    struct Pending {
        bytes32 newKey;
        bytes32 slotId;
        address keyPointer;
        uint40 executeAfter;
        uint40 expiresAt;
    }

    enum DropReason {
        DkimKeyChanged,
        Expired,
        ModuleChanged
    }

    struct Request {
        address account;
        bytes domain;
        bytes selector;
        bytes32 newKey;
        uint64 expiry;
        bytes32 nullifier;
    }

    uint64 public constant MIN_DELAY = 1 days;
    uint64 public constant MAX_DELAY = 90 days;
    /// @notice Timelock of an enrolment (an account with no key, hence no veto).
    uint64 public constant ENROL_DELAY = 1 days;
    /// @notice How long after its timelock a pending change can still be executed.
    uint40 public constant EXECUTION_WINDOW = 7 days;

    IDkimEmailVerifier public immutable verifier;
    DkimKeyRegistry public immutable registry;

    mapping(address account => Config) internal _configs;
    mapping(address account => Pending) internal _pending;
    mapping(bytes32 nullifier => bool) public nullifierUsed;

    event Configured(
        address indexed account, bytes32 emailCommitment, uint64 delay, uint64 nonce, uint64 epoch
    );
    event KeyChangeRequested(
        address indexed account,
        bytes32 newKey,
        bytes32 slotId,
        bytes32 keyHash,
        uint64 executeAfter,
        bool enrol
    );
    event KeyChangeExecuted(address indexed account, bytes32 newKey);
    event KeyChangeVetoed(address indexed account, bytes32 newKey);
    event KeyChangeDropped(address indexed account, bytes32 newKey, DropReason reason);

    error LayoutMismatch();
    error InvalidDelay();
    error ZeroCommitment();
    error NotConfigured();
    error ModuleNotEnabled();
    error RequestPending();
    error NoPendingRequest();
    error TimelockActive();
    error Expired();
    error NullifierUsed();
    error ZeroKey();
    error KeyRotationPending();

    constructor(IDkimEmailVerifier verifier_, DkimKeyRegistry registry_) {
        if (verifier_.publicInputLayout() != DkimPublicInputs.LAYOUT_ID) revert LayoutMismatch();
        verifier = verifier_;
        registry = registry_;
    }

    // ---------------------------------------------------------------- account-side

    /// @notice Sets the caller's email commitment and timelock for its current module epoch.
    ///         Cancels any pending request and advances the nonce, so emails written for the old
    ///         configuration stop working. The caller must be an `IRecoverableAccount`.
    function configure(bytes32 emailCommitment, uint64 delay) external {
        if (delay < MIN_DELAY || delay > MAX_DELAY) revert InvalidDelay();
        // Zero marks an unconfigured account; a SHA-256 output is zero with negligible probability.
        if (emailCommitment == bytes32(0)) revert ZeroCommitment();
        uint64 epoch = IRecoverableAccount(msg.sender).moduleEpoch();
        Config storage c = _configs[msg.sender];
        c.emailCommitment = emailCommitment;
        c.delay = delay;
        c.epoch = epoch;
        uint64 nonce = ++c.nonce;
        delete _pending[msg.sender];
        emit Configured(msg.sender, emailCommitment, delay, nonce, epoch);
    }

    /// @inheritdoc IRecoveryModule
    function isConfigured(address account) external view returns (bool) {
        Config storage c = _configs[account];
        return c.emailCommitment != bytes32(0) && c.epoch == IRecoverableAccount(account).moduleEpoch();
    }

    /// @notice Cancels the caller's pending key change. Called by the account, i.e. its current key.
    function veto() external {
        Pending memory p = _pending[msg.sender];
        if (p.executeAfter == 0) revert NoPendingRequest();
        delete _pending[msg.sender];
        emit KeyChangeVetoed(msg.sender, p.newKey);
    }

    /// @inheritdoc IRecoveryModule
    /// @dev Tidies up eagerly; safety does not depend on it, since the account's module epoch also
    ///      advanced (see the contract notes).
    function onModuleRemoved() external {
        Pending memory p = _pending[msg.sender];
        if (p.executeAfter != 0) {
            delete _pending[msg.sender];
            emit KeyChangeVetoed(msg.sender, p.newKey);
        }
        Config storage c = _configs[msg.sender];
        if (c.emailCommitment != bytes32(0)) ++c.nonce;
    }

    // ---------------------------------------------------------------- permissionless

    /// @notice Starts a key change from an email proof. Anyone may submit; the proof binds every field.
    ///         Replaces a pending change only if that change can no longer execute, emitting
    ///         `KeyChangeDropped` for it.
    function request(Request calldata r, bytes calldata proof) external {
        Config storage c = _configs[r.account];
        bytes32 commitment = c.emailCommitment;
        if (commitment == bytes32(0)) revert NotConfigured();
        IRecoverableAccount account = IRecoverableAccount(r.account);
        if (account.recoveryModule() != address(this)) revert ModuleNotEnabled();
        if (account.moduleEpoch() != c.epoch) revert NotConfigured();
        bytes32 droppedKey;
        DropReason dropReason;
        Pending storage existing = _pending[r.account];
        if (existing.executeAfter != 0) {
            Pending memory old = existing;
            bool dropped;
            (dropped, dropReason) = _dropReason(r.account, old);
            if (!dropped) revert RequestPending();
            droppedKey = old.newKey;
        }
        if (r.newKey == bytes32(0)) revert ZeroKey();
        if (block.timestamp > r.expiry) revert Expired();
        if (nullifierUsed[r.nullifier]) revert NullifierUsed();

        bytes32 slotId = DkimNames.slotId(r.domain, r.selector);
        (bytes32 keyHash, address pointer, uint64 stableUntil) = registry.resolveStable(r.account, slotId);

        bool enrol = account.signerKey() == bytes32(0);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint40 executeAfter = uint40(block.timestamp + (enrol ? ENROL_DELAY : c.delay));
        if (stableUntil <= executeAfter) revert KeyRotationPending();

        uint64 nonce = c.nonce;
        _verify(r, commitment, nonce, pointer, proof);

        nullifierUsed[r.nullifier] = true;
        c.nonce = nonce + 1;
        uint40 expiresAt = executeAfter + EXECUTION_WINDOW;
        _pending[r.account] = Pending(r.newKey, slotId, pointer, executeAfter, expiresAt);
        // Every external call above is a STATICCALL (view functions), so nothing can re-enter.
        // forge-lint: disable-start(reentrancy-events)
        if (droppedKey != bytes32(0)) emit KeyChangeDropped(r.account, droppedKey, dropReason);
        emit KeyChangeRequested(r.account, r.newKey, slotId, keyHash, executeAfter, enrol);
        // forge-lint: disable-end(reentrancy-events)
    }

    /// @notice Applies a pending key change after its timelock. If it can no longer apply (the DKIM key
    ///         it was proved under is no longer the one the account accepts, the account changed its
    ///         module, or its execution window passed), drops it instead, so a new email can be used.
    function execute(address account) external {
        Pending memory p = _pending[account];
        if (p.executeAfter == 0) revert NoPendingRequest();
        if (block.timestamp < p.executeAfter) revert TimelockActive();
        delete _pending[account];
        (bool dropped, DropReason reason) = _dropReason(account, p);
        if (dropped) {
            emit KeyChangeDropped(account, p.newKey, reason);
            return;
        }
        emit KeyChangeExecuted(account, p.newKey);
        IRecoverableAccount(account).setSignerFromModule(p.newKey);
    }

    // ---------------------------------------------------------------- views

    /// @notice The DKIM statement's public inputs for request `r` (layout v2).
    function publicInputs(Request calldata r, bytes32 commitment, uint64 nonce, address keyPointer)
        public
        view
        returns (uint32[] memory)
    {
        return DkimPublicInputs.encode(_statement(r, commitment, nonce, keyPointer));
    }

    // ---------------------------------------------------------------- internal

    /// @dev Calls `verifier.verify(inputs, proof)` with the public inputs written straight into the
    ///      ABI-encoded calldata, instead of into a separate array that the encoder would copy.
    ///      Layout from `p`: selector in bytes [28, 32), then the head (0x40, offset of `proof`), the
    ///      array length and its `COUNT` words, then `proof`'s length and zero-padded bytes: exactly
    ///      `abi.encodeCall(IStarkVerifier.verify, (inputs, proof))`.
    function _verify(
        Request calldata r,
        bytes32 commitment,
        uint64 nonce,
        address keyPointer,
        bytes calldata proof
    ) internal view {
        uint256 count = DkimPublicInputs.COUNT;
        bytes4 selector = IStarkVerifier.verify.selector;
        uint32[] memory inputs;
        uint256 p;
        uint256 callLen;
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(p, shr(224, selector))
            mstore(add(p, 0x20), 0x40)
            mstore(add(p, 0x40), add(0x60, shl(5, count)))
            inputs := add(p, 0x60)
            mstore(inputs, count)
            let proofHead := add(add(inputs, 0x20), shl(5, count))
            mstore(proofHead, proof.length)
            // Zero the last word first, so the proof is zero padded as the ABI encoder would pad it.
            let end := add(add(proofHead, 0x20), and(add(proof.length, 0x1f), not(0x1f)))
            mstore(sub(end, 0x20), 0)
            calldatacopy(add(proofHead, 0x20), proof.offset, proof.length)
            callLen := sub(end, add(p, 0x1c))
            mstore(0x40, end)
        }
        DkimPublicInputs.write(inputs, _statement(r, commitment, nonce, keyPointer));
        address target = address(verifier);
        assembly ("memory-safe") {
            if iszero(staticcall(gas(), target, add(p, 0x1c), callLen, 0, 0)) {
                let m := mload(0x40)
                returndatacopy(m, 0, returndatasize())
                revert(m, returndatasize())
            }
        }
    }

    function _statement(Request calldata r, bytes32 commitment, uint64 nonce, address keyPointer)
        internal
        view
        returns (DkimPublicInputs.Statement memory)
    {
        return DkimPublicInputs.Statement({
            modulus: KeyStore.read(keyPointer),
            domain: r.domain,
            selector: r.selector,
            commitment: commitment,
            commandHash: DkimPublicInputs.commandHash(
                r.newKey, r.account, block.chainid, nonce, r.expiry, address(this)
            ),
            nullifier: r.nullifier
        });
    }

    /// @dev Whether a pending change can no longer execute, and why: outside its execution window,
    ///      the account changed its module or epoch, or the DKIM key it was proved under is no longer
    ///      the one the account accepts.
    function _dropReason(address account, Pending memory p)
        internal
        view
        returns (bool dropped, DropReason reason)
    {
        if (block.timestamp > p.expiresAt) return (true, DropReason.Expired);
        if (!_moduleCurrent(account)) return (true, DropReason.ModuleChanged);
        if (!_keyAccepted(account, p.slotId, p.keyPointer)) return (true, DropReason.DkimKeyChanged);
    }

    /// @dev Whether `account` still has this module enabled in the epoch it configured.
    function _moduleCurrent(address account) internal view returns (bool) {
        IRecoverableAccount a = IRecoverableAccount(account);
        return a.recoveryModule() == address(this) && a.moduleEpoch() == _configs[account].epoch;
    }

    function _keyAccepted(address account, bytes32 slotId, address keyPointer) internal view returns (bool) {
        try registry.resolve(account, slotId) returns (bytes32, address pointer) {
            return pointer == keyPointer;
        } catch {
            return false;
        }
    }

    function configOf(address account) external view returns (Config memory) {
        return _configs[account];
    }

    function pendingOf(address account) external view returns (Pending memory) {
        return _pending[account];
    }

    /// @notice The Subject line `account` must send to set `newKey`, for the current nonce.
    function commandFor(address account, bytes32 newKey, uint64 expiry)
        external
        view
        returns (string memory)
    {
        return string(
            DkimPublicInputs.command(
                newKey, account, block.chainid, _configs[account].nonce, expiry, address(this)
            )
        );
    }
}
