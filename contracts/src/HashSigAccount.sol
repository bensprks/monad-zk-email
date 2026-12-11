// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Account} from "openzeppelin/account/Account.sol";
import {ERC7821} from "openzeppelin/account/extensions/draft-ERC7821.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {EIP712} from "openzeppelin/utils/cryptography/EIP712.sol";
import {ERC7739} from "openzeppelin/utils/cryptography/signers/draft-ERC7739.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

import {IRecoverableAccount} from "./interfaces/IAccount.sol";
import {IRecoveryModule} from "./interfaces/IRecoveryModule.sol";
import {LeanSphincsCall} from "./lib/LeanSphincsCall.sol";

/// @title HashSigAccount
/// @notice An ERC-4337 account whose key is leanSPHINCS, a stateless hash-based signature over
///         Keccak-256, with email recovery. Built from OpenZeppelin Contracts' audited account parts:
///
///         - `Account`: ERC-4337 validation. Anyone (a bundler, or an app paying through a paymaster)
///           submits the account's user operations to the EntryPoint.
///         - `ERC7739`: ERC-1271 `isValidSignature` for other contracts (for example a registry that
///           asks the owner of an identity whether it signed a grant), with the signed hash bound to
///           this account and chain.
///         - `ERC7821`: batches of calls, from the EntryPoint or the account itself.
///
///         The signer is this contract's own (`_rawSignatureValidation`): the key is
///         `signerKey = keccak256(P || root)`, one storage slot, and signatures are checked by
///         `ethereum/lean-sphincs`'s `LeanSphincs`, unchanged (`LeanSphincsCall`).
///
/// @dev Deployed as minimal proxies by `HashSigAccountFactory`; the implementation's immutables are
///      shared by every clone. By default the implementation itself is the verifier, inheriting
///      `LeanSphincs`: a user operation has already loaded it through the proxy, so the call to it
///      pays no cold account access.
///
///      Authorities: the current key controls everything. The recovery module may only replace the
///      key, and only through its own timelock, which the current key can veto. Every account has a
///      key or a configured recovery module: `initialize` and `setRecoveryModule` refuse a module that
///      does not report the account configured, and an account created without a key must have one.
///      Each module change advances `moduleEpoch`, which a module uses to drop state from before the
///      change even if its removal hook did not run.
contract HashSigAccount is Account, EIP712, ERC7739, ERC7821, LeanSphincs, IRecoverableAccount {
    /// @notice Gas given to a removed module's `onModuleRemoved` hook.
    uint256 public constant REMOVAL_HOOK_GAS = 100_000;

    IEntryPoint internal immutable _entryPoint;
    /// @notice The contract whose `LeanSphincs.verify` checks signatures: the implementation unless
    ///         another was given.
    address public immutable verifier;

    /// @inheritdoc IRecoverableAccount
    /// @dev `keccak256(P || root)` of the current leanSPHINCS public key, or zero before enrolment.
    bytes32 public signerKey;
    bool internal _initialized;
    address public recoveryModule;
    /// @inheritdoc IRecoverableAccount
    uint64 public moduleEpoch;

    event SignerChanged(bytes32 indexed newKey, address indexed by);
    event RecoveryModuleChanged(address indexed module, uint64 epoch);

    error AlreadyInitialized();
    error NotSelf();
    error NotRecoveryModule();
    error ZeroKey();
    error NoAuthority();
    error ModuleNotConfigured();
    error RemovalHookOutOfGas();

    /// @param entryPoint_ The EntryPoint; zero for OpenZeppelin's default (v0.9).
    /// @param verifier_ A contract with `LeanSphincs.verify`; zero for this implementation (the default).
    constructor(IEntryPoint entryPoint_, address verifier_) EIP712("HashSigAccount", "1") {
        _entryPoint = address(entryPoint_) == address(0) ? super.entryPoint() : entryPoint_;
        verifier = verifier_ == address(0) ? address(this) : verifier_;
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
        if (key != bytes32(0)) _setKey(key);
        if (module != address(0)) {
            recoveryModule = module;
            emit RecoveryModuleChanged(module, 0);
            _enable(module, moduleInit);
        }
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    // ---------------------------------------------------------------- key management

    /// @notice Rotates to a new key. Only the account itself, i.e. the current key.
    function setSigner(bytes32 newKey) external {
        if (msg.sender != address(this)) revert NotSelf();
        _setKey(newKey);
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
        _setKey(newKey);
    }

    // ---------------------------------------------------------------- internal

    /// @dev A leanSPHINCS signature of `hash` by the current key. Reads one slot, writes none.
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature)
        internal
        view
        override
        returns (bool)
    {
        bytes32 key = signerKey;
        return key != bytes32(0) && LeanSphincsCall.verify(verifier, key, hash, 0, signature);
    }

    /// @dev The EntryPoint, as well as the account itself, may run batches.
    function _erc7821AuthorizedExecutor(address caller, bytes32 mode, bytes calldata executionData)
        internal
        view
        override
        returns (bool)
    {
        return caller == address(entryPoint())
            || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }

    function _enable(address module, bytes calldata moduleInit) internal {
        if (moduleInit.length != 0) {
            (bool ok, bytes memory ret) = module.call(moduleInit);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
        if (!IRecoveryModule(module).isConfigured(address(this))) revert ModuleNotConfigured();
    }

    function _setKey(bytes32 newKey) internal {
        if (newKey == bytes32(0)) revert ZeroKey();
        signerKey = newKey;
        emit SignerChanged(newKey, msg.sender);
    }
}
