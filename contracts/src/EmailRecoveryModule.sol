// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DkimKeyRegistry} from "./DkimKeyRegistry.sol";
import {IDkimEmailVerifier} from "./interfaces/IDkimEmailVerifier.sol";
import {IRecoverableAccount} from "./interfaces/IAccount.sol";
import {DkimNames} from "./lib/DkimNames.sol";
import {DkimPublicInputs} from "./lib/DkimPublicInputs.sol";
import {KeyStore} from "./lib/KeyStore.sol";
import {PublicInputs} from "monad-pq-zk/stark/PublicInputs.sol";

/// @title EmailRecoveryModule
/// @notice Lets a DKIM-signed email from the owner's address enrol or replace an account's
///         post-quantum key, after a timelock that the current key can veto.
/// @dev DKIM keys are RSA-2048, which a quantum adversary could forge. Email is therefore never
///      sufficient on its own: every change waits `delay` seconds, during which the current key may
///      call `veto`. An account with no key yet (enrolment) has no veto, so before enrolment it is
///      only as strong as DKIM.
///
///      Flow: the owner sends an email whose Subject is `DkimPublicInputs.command(...)`; anyone
///      submits the proof with `request`; after the delay anyone calls `execute`.
///
///      Replay protection: the command binds chain id, account, module and the account's nonce,
///      which every request and configuration change advances; the proof's nullifier, derived from
///      the DKIM signature, can be used once across all accounts.
contract EmailRecoveryModule {
    struct Config {
        bytes32 emailCommitment;
        uint64 delay;
        uint64 nonce;
    }

    struct Pending {
        bytes32 newKey;
        bytes32 slotId;
        bytes32 keyHash;
        uint64 executeAfter;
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

    IDkimEmailVerifier public immutable verifier;
    DkimKeyRegistry public immutable registry;

    mapping(address account => Config) internal _configs;
    mapping(address account => Pending) internal _pending;
    mapping(bytes32 nullifier => bool) public nullifierUsed;

    event Configured(address indexed account, bytes32 emailCommitment, uint64 delay, uint64 nonce);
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

    error LayoutMismatch();
    error InvalidDelay();
    error NotConfigured();
    error ModuleNotEnabled();
    error RequestPending();
    error NoPendingRequest();
    error TimelockActive();
    error Expired();
    error NullifierUsed();
    error ZeroKey();
    error DkimKeyChanged();

    constructor(IDkimEmailVerifier verifier_, DkimKeyRegistry registry_) {
        if (verifier_.publicInputLayout() != DkimPublicInputs.LAYOUT_ID) revert LayoutMismatch();
        verifier = verifier_;
        registry = registry_;
    }

    // ---------------------------------------------------------------- account-side

    /// @notice Sets the caller's email commitment and timelock. Cancels any pending request and
    ///         advances the nonce, so emails written for the old configuration stop working.
    function configure(bytes32 emailCommitment, uint64 delay) external {
        if (delay < MIN_DELAY || delay > MAX_DELAY) revert InvalidDelay();
        // Reverts unless every lane is a canonical field element, as the circuit outputs it.
        PublicInputs.writeDigest(new uint32[](8), 0, emailCommitment);
        Config storage c = _configs[msg.sender];
        c.emailCommitment = emailCommitment;
        c.delay = delay;
        uint64 nonce = ++c.nonce;
        delete _pending[msg.sender];
        // forge-lint: disable-next-line(reentrancy-events)
        emit Configured(msg.sender, emailCommitment, delay, nonce);
    }

    /// @notice Cancels the caller's pending key change. Called by the account, i.e. its current key.
    function veto() external {
        Pending memory p = _pending[msg.sender];
        if (p.executeAfter == 0) revert NoPendingRequest();
        delete _pending[msg.sender];
        emit KeyChangeVetoed(msg.sender, p.newKey);
    }

    // ---------------------------------------------------------------- permissionless

    /// @notice Starts a key change from an email proof. Anyone may submit; the proof binds every field.
    function request(Request calldata r, bytes calldata proof) external {
        Config storage c = _configs[r.account];
        bytes32 commitment = c.emailCommitment;
        if (commitment == bytes32(0)) revert NotConfigured();
        if (IRecoverableAccount(r.account).recoveryModule() != address(this)) revert ModuleNotEnabled();
        if (_pending[r.account].executeAfter != 0) revert RequestPending();
        if (r.newKey == bytes32(0)) revert ZeroKey();
        if (block.timestamp > r.expiry) revert Expired();
        if (nullifierUsed[r.nullifier]) revert NullifierUsed();

        bytes32 slotId = DkimNames.slotId(r.domain, r.selector);
        (bytes32 keyHash, address pointer) = registry.resolve(r.account, slotId);

        uint64 nonce = c.nonce;
        verifier.verify(publicInputs(r, commitment, nonce, pointer), proof);

        nullifierUsed[r.nullifier] = true;
        c.nonce = nonce + 1;
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 executeAfter = uint64(block.timestamp) + c.delay;
        _pending[r.account] = Pending(r.newKey, slotId, keyHash, executeAfter);
        // Every external call above is a STATICCALL (view functions), so nothing can re-enter.
        // forge-lint: disable-start(reentrancy-events)
        emit KeyChangeRequested(
            r.account,
            r.newKey,
            slotId,
            keyHash,
            executeAfter,
            IRecoverableAccount(r.account).signerKey() == bytes32(0)
        );
        // forge-lint: disable-end(reentrancy-events)
    }

    /// @notice Applies a pending key change after its timelock. The DKIM key it was proved under must
    ///         still be the one the account accepts (not rotated away, unpinned or revoked).
    function execute(address account) external {
        Pending memory p = _pending[account];
        if (p.executeAfter == 0) revert NoPendingRequest();
        if (block.timestamp < p.executeAfter) revert TimelockActive();
        (bytes32 keyHash, address pointer) = registry.resolve(account, p.slotId);
        if (keyHash != p.keyHash || pointer == address(0)) revert DkimKeyChanged();
        delete _pending[account];
        emit KeyChangeExecuted(account, p.newKey);
        IRecoverableAccount(account).setSignerFromModule(p.newKey);
    }

    // ---------------------------------------------------------------- views

    /// @notice The DKIM statement's public inputs for request `r` (layout v1).
    function publicInputs(Request calldata r, bytes32 commitment, uint64 nonce, address keyPointer)
        public
        view
        returns (uint32[] memory)
    {
        bytes32 cmd = DkimPublicInputs.commandHash(
            r.newKey, r.account, block.chainid, nonce, r.expiry, address(this)
        );
        return DkimPublicInputs.encode(
            DkimPublicInputs.Statement({
                modulus: KeyStore.read(keyPointer),
                domain: r.domain,
                selector: r.selector,
                commitment: commitment,
                commandHash: cmd,
                nullifier: r.nullifier
            })
        );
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
