// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

import {IAccount, IRecoverableAccount, PackedUserOperation} from "./interfaces/IAccount.sol";
import {ILeanSphincsVerifier} from "./interfaces/ILeanSphincsVerifier.sol";
import {IRecoveryModule} from "./interfaces/IRecoveryModule.sol";

/// @title HashSigAccount
/// @notice ERC-4337 account whose signer is a leanSPHINCS key: `ethereum/lean-sphincs`, a stateless
///         hash-based signature over Keccak-256 (FORS 16x10, hypertree 18+5+5, WOTS+C 36 chains).
/// @dev Deployed as minimal proxies by `HashSigAccountFactory`; the implementation's immutables are
///      shared by every clone.
///
///      Key and signature: `signerKey = keccak256(P || root)` over the 36-byte leanSPHINCS public key
///      (18 + 18 bytes). A user operation's signature is `P || root || sig`, 36 + 5,646 = 5,682 bytes,
///      and `sig` signs the 36-byte message `userOpHash || 00000000`.
///
///      Verifier: the implementation contains `ethereum/lean-sphincs`'s `LeanSphincs` verifier
///      unchanged (inherited), and by default `sigVerifier` is the implementation itself, which a
///      user operation has already loaded (warm), so the `STATICCALL` costs no cold account access.
///
///      Stateless: leanSPHINCS needs no one-time-leaf state, so validation reads one slot and writes
///      none. A key is safe on any number of devices, up to the scheme's lifetime signature limit
///      (340,000 for its standard profile), which the account does not count.
///
///      Authorities: the current key controls everything through `execute`. The recovery module may
///      only replace the key, and only through its own timelock, which the current key can veto.
///      Every account has a key or a configured recovery module: `initialize` and `setRecoveryModule`
///      refuse a module that does not report the account configured, and an account created without
///      a key must have one. Each module change advances `moduleEpoch`, which a module uses to drop
///      state from before the change even if its removal hook did not run.
contract HashSigAccount is IAccount, IRecoverableAccount, LeanSphincs {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    /// @notice Bytes of a user operation's signature: public key (36) and leanSPHINCS signature (5,646).
    uint256 public constant SIGNATURE_LENGTH = 5682;
    uint256 internal constant LEAN_SIGNATURE_LENGTH = 5646;
    /// @notice Gas given to a removed module's `onModuleRemoved` hook.
    uint256 public constant REMOVAL_HOOK_GAS = 100_000;

    address public immutable entryPoint;
    /// @notice The leanSPHINCS verifier: this implementation unless another was given at deployment.
    ILeanSphincsVerifier public immutable sigVerifier;

    bytes32 public signerKey;
    bool internal _initialized;
    address public recoveryModule;
    /// @inheritdoc IRecoverableAccount
    uint64 public moduleEpoch;

    event SignerChanged(bytes32 indexed newKey, address indexed by);
    event RecoveryModuleChanged(address indexed module, uint64 epoch);

    error AlreadyInitialized();
    error NotEntryPoint();
    error NotEntryPointOrSelf();
    error NotSelf();
    error NotRecoveryModule();
    error ZeroKey();
    error NoAuthority();
    error ModuleNotConfigured();
    error RemovalHookOutOfGas();

    /// @param verifier_ Zero to verify with this implementation's own `LeanSphincs` code.
    constructor(address entryPoint_, ILeanSphincsVerifier verifier_) {
        entryPoint = entryPoint_;
        sigVerifier = address(verifier_) == address(0) ? ILeanSphincsVerifier(address(this)) : verifier_;
        _initialized = true;
    }

    /// @notice One-time setup, called by the factory in the deploying transaction. `key` may be zero
    ///         for an account that will enrol its first key by email, which then needs `module`.
    ///         `moduleInit` is called on `module` from this account (for example
    ///         `EmailRecoveryModule.configure`), after which the module must report it configured.
    function initialize(bytes32 key, address module, bytes calldata moduleInit) external {
        if (_initialized) revert AlreadyInitialized();
        _initialized = true;
        if (key == bytes32(0) && module == address(0)) revert NoAuthority();
        if (key != bytes32(0)) _setSigner(key);
        if (module != address(0)) {
            recoveryModule = module;
            emit RecoveryModuleChanged(module, 0);
            _enable(module, moduleInit);
        }
    }

    receive() external payable {}

    // ---------------------------------------------------------------- ERC-4337

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        validationData = _validateSignature(userOpHash, 0, userOp.signature);
        if (missingAccountFunds != 0) {
            // The EntryPoint checks the deposit; a failed transfer surfaces there.
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            ok;
        }
    }

    function execute(address target, uint256 value, bytes calldata data) external {
        _onlyEntryPointOrSelf();
        _call(target, value, data);
    }

    function executeBatch(Call[] calldata calls) external {
        _onlyEntryPointOrSelf();
        for (uint256 i = 0; i < calls.length; ++i) {
            _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    // ---------------------------------------------------------------- key management

    /// @notice Rotates to a new key. Only the account itself, i.e. the current key.
    function setSigner(bytes32 newKey) external {
        if (msg.sender != address(this)) revert NotSelf();
        _setSigner(newKey);
    }

    /// @notice Changes the recovery module (zero disables email recovery). Only the current key.
    ///         Advances `moduleEpoch`, so nothing a module held from before revives, then calls
    ///         `moduleInit` on the new module, which must then report this account configured. The
    ///         removed module's hook gets `REMOVAL_HOOK_GAS`; a module that reverts cannot block its
    ///         removal, but a call left too little gas to run it reverts.
    function setRecoveryModule(address module, bytes calldata moduleInit) external {
        if (msg.sender != address(this)) revert NotSelf();
        address old = recoveryModule;
        recoveryModule = module;
        uint64 epoch = ++moduleEpoch;
        emit RecoveryModuleChanged(module, epoch);
        if (old != address(0) && old != module) {
            bytes4 hook = IRecoveryModule.onModuleRemoved.selector;
            bool ok;
            // No return data is copied, so the removed module cannot make the call expensive.
            assembly ("memory-safe") {
                mstore(0x00, hook)
                ok := call(REMOVAL_HOOK_GAS, old, 0, 0x00, 0x04, 0x00, 0x00)
            }
            // The hook may have failed only for want of gas: then at most 1/64 of its budget remains.
            if (!ok && gasleft() <= REMOVAL_HOOK_GAS / 63) revert RemovalHookOutOfGas();
        }
        if (module != address(0)) _enable(module, moduleInit);
    }

    /// @inheritdoc IRecoverableAccount
    function setSignerFromModule(bytes32 newKey) external {
        if (msg.sender != recoveryModule || msg.sender == address(0)) revert NotRecoveryModule();
        _setSigner(newKey);
    }

    // ---------------------------------------------------------------- internal

    /// @dev 0 if `signature` is `P || root || sig` with `keccak256(P || root) == signerKey` and `sig` a
    ///      valid leanSPHINCS signature of `m0 || m1[:4]`; else `SIG_VALIDATION_FAILED`. User operations
    ///      pass `m1 = 0`; `m1` is a parameter so tests can drive this code with upstream vectors.
    function _validateSignature(bytes32 m0, bytes32 m1, bytes calldata signature)
        internal
        view
        returns (uint256)
    {
        bytes32 key = signerKey;
        if (key == bytes32(0) || signature.length != SIGNATURE_LENGTH) return SIG_VALIDATION_FAILED;
        address verifier = address(sigVerifier);
        bytes4 selector = ILeanSphincsVerifier.verify.selector;
        bool ok;
        assembly ("memory-safe") {
            let off := signature.offset
            calldatacopy(0x00, off, 36)
            if eq(keccak256(0x00, 36), key) {
                // The 18-byte halves of the key, left-aligned with their 14 low bytes zero.
                let high := not(sub(shl(112, 1), 1))
                let p := mload(0x40)
                // verify(P, root, m0, m1, sig): selector, five head words, length, then `sig` padded.
                mstore(p, selector)
                mstore(add(p, 0x04), and(calldataload(off), high))
                mstore(add(p, 0x24), and(calldataload(add(off, 18)), high))
                mstore(add(p, 0x44), m0)
                mstore(add(p, 0x64), m1)
                mstore(add(p, 0x84), 0xa0)
                mstore(add(p, 0xa4), LEAN_SIGNATURE_LENGTH)
                // The padding of `sig` (18 bytes) lies in the word written here before the copy.
                mstore(add(p, add(0xc4, 5632)), 0)
                calldatacopy(add(p, 0xc4), add(off, 36), LEAN_SIGNATURE_LENGTH)
                let success := staticcall(gas(), verifier, p, add(0xc4, 5664), 0x00, 0x20)
                ok := and(success, and(eq(returndatasize(), 0x20), eq(mload(0x00), 1)))
            }
        }
        return ok ? 0 : SIG_VALIDATION_FAILED;
    }

    function _enable(address module, bytes calldata moduleInit) internal {
        if (moduleInit.length != 0) _call(module, 0, moduleInit);
        if (!IRecoveryModule(module).isConfigured(address(this))) revert ModuleNotConfigured();
    }

    function _setSigner(bytes32 newKey) internal {
        if (newKey == bytes32(0)) revert ZeroKey();
        signerKey = newKey;
        emit SignerChanged(newKey, msg.sender);
    }

    function _onlyEntryPointOrSelf() internal view {
        if (msg.sender != entryPoint && msg.sender != address(this)) revert NotEntryPointOrSelf();
    }

    function _call(address target, uint256 value, bytes calldata data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}
