// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Account} from "openzeppelin/account/Account.sol";
import {ERC7821} from "openzeppelin/account/extensions/draft-ERC7821.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {ERC1155Holder} from "openzeppelin/token/ERC1155/utils/ERC1155Holder.sol";
import {ERC721Holder} from "openzeppelin/token/ERC721/utils/ERC721Holder.sol";
import {EIP712} from "openzeppelin/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "openzeppelin/utils/cryptography/SignatureChecker.sol";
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
///         - `ERC7821`: batches of calls, from the EntryPoint or the account itself. A call to
///           `address(0)` is a call to the account itself.
///         - `ERC721Holder`, `ERC1155Holder`: the account accepts NFTs sent with `safeTransferFrom`.
///
///         The signer is this contract's own (`_rawSignatureValidation`). The account stores one word,
///         `signerKey`, which commits to a signature scheme and a public key (`keyOf`):
///
///           built-in leanSPHINCS (verifier 0)   keccak256(publicKey)
///           an ERC-7913 verifier                keccak256(abi.encode(verifier, keccak256(publicKey)))
///
///         and a signature carries both: `verifier[20] || uint16 keyLength || publicKey || sig`. The
///         built-in scheme is `ethereum/lean-sphincs`'s `LeanSphincs`, unchanged (`LeanSphincsCall`).
///         Moving to another scheme (an audited leanSPHINCS, a precompile-backed SLH-DSA verifier) is
///         a key change like any other, by `setSigner` or by email recovery, at the same address.
///
/// @dev Deployed as minimal proxies by `HashSigAccountFactory`; the implementation's immutables are
///      shared by every clone. By default the implementation itself checks the built-in scheme,
///      inheriting `LeanSphincs`: a user operation has already loaded it through the proxy, so the
///      call to it pays no cold account access.
///
///      Authorities: the current key controls everything. The recovery module may only replace the
///      key, and only through its own timelock, which the current key can veto. Every account has a
///      key or a configured recovery module: `initialize` and `setRecoveryModule` refuse a module that
///      does not report the account configured, and an account created without a key must have one.
///      Each module change advances `moduleEpoch`, which a module uses to drop state from before the
///      change even if its removal hook did not run.
contract HashSigAccount is
    Account,
    EIP712,
    ERC7739,
    ERC7821,
    ERC721Holder,
    ERC1155Holder,
    LeanSphincs,
    IRecoverableAccount
{
    /// @notice Gas given to a removed module's `onModuleRemoved` hook.
    uint256 public constant REMOVAL_HOOK_GAS = 100_000;

    IEntryPoint internal immutable _entryPoint;
    /// @notice The contract whose `LeanSphincs.verify` checks keys of the built-in scheme (verifier 0):
    ///         the implementation unless another was given.
    address public immutable leanSphincs;

    /// @inheritdoc IRecoverableAccount
    /// @dev The current key's commitment (`keyOf`), or zero before enrolment.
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
    /// @param leanSphincs_ A contract with `LeanSphincs.verify` for the built-in scheme; zero for this
    ///        implementation (the default).
    constructor(IEntryPoint entryPoint_, address leanSphincs_) EIP712("HashSigAccount", "1") {
        _entryPoint = address(entryPoint_) == address(0) ? super.entryPoint() : entryPoint_;
        leanSphincs = leanSphincs_ == address(0) ? address(this) : leanSphincs_;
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

    /// @notice The `signerKey` for `publicKey` under `verifier`, which is zero for the built-in
    ///         leanSPHINCS scheme or else an ERC-7913 verifier. The two forms hash inputs of different
    ///         lengths (the built-in scheme checks only 36-byte keys; the other form hashes 64 bytes), so
    ///         a key of one form is never a key of the other.
    function keyOf(address verifier, bytes calldata publicKey) public pure returns (bytes32) {
        return
            verifier == address(0)
                ? keccak256(publicKey)
                : keccak256(abi.encode(verifier, keccak256(publicKey)));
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

    /// @dev A signature of `hash` by the current key. Reads one slot, writes none.
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature)
        internal
        view
        override
        returns (bool)
    {
        return _checkSignature(signerKey, hash, 0, signature);
    }

    /// @dev Whether `signature` = `verifier[20] || uint16 keyLength || publicKey || sig` carries a key
    ///      with `keyOf(verifier, publicKey) == key` and its signature of `m0 || m1[:4]`. Accounts pass
    ///      `m1 = 0`; tests pass upstream vectors' `m1` (built-in scheme only). An ERC-7913 key must be
    ///      non-empty, so a verifier is never checked as a plain address.
    function _checkSignature(bytes32 key, bytes32 m0, bytes32 m1, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        if (key == bytes32(0) || signature.length < 22) return false;
        address verifier = address(bytes20(signature[:20]));
        uint256 end = 22 + uint16(bytes2(signature[20:22]));
        if (signature.length < end) return false;
        bytes calldata publicKey = signature[22:end];
        if (keyOf(verifier, publicKey) != key) return false;
        if (verifier == address(0)) {
            return LeanSphincsCall.verify(leanSphincs, publicKey, m0, m1, signature[end:]);
        }
        return m1 == 0 && publicKey.length != 0
            && SignatureChecker.isValidSignatureNow(
            abi.encodePacked(verifier, publicKey), m0, signature[end:]
        );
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
