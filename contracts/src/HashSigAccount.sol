// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IAccount, IRecoverableAccount, PackedUserOperation} from "./interfaces/IAccount.sol";
import {IRecoveryModule} from "./interfaces/IRecoveryModule.sol";
import {TargetSumXmss} from "monad-pq-zk/sig/TargetSumXmss.sol";

/// @title HashSigAccount
/// @notice ERC-4337 account whose signer is a stateful hash-based key: `monad-pq-zk`'s
///         `TargetSumXmss` (Winternitz one-time signatures under an XMSS tree, Keccak-256), parameter
///         set `W16_V32_H14`.
/// @dev Deployed as minimal proxies by `HashSigAccountFactory`; the implementation's EntryPoint
///      immutable is shared by every clone.
///
///      Signatures: `signerKey = keccak256(publicSeed || root)` and a user operation's signature is
///      `IHashSigVerifier`'s encoding, `publicSeed || root || leafIndex || rho || y_0..y_31 ||
///      path_0..path_13` (1,600 bytes). The verifier library is inlined with constant parameters,
///      which `monad-pq-zk` measured at about 11k gas less per operation on Monad than a
///      `STATICCALL` to a shared `TargetSumXmssVerifier`.
///
///      One-time leaves: each accepted signature marks its leaf in a bitmap kept per key epoch, and a
///      second signature on the same leaf is refused. A new key (rotation by the account itself, or
///      enrolment/recovery by the module) starts a new epoch with a fresh bitmap.
///
///      Authorities: the current key controls everything through `execute`. The recovery module may
///      only replace the key, and only through its own timelock, which the current key can veto.
contract HashSigAccount is IAccount, IRecoverableAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    /// @notice Signature parameters: w = 16, 32 chains, tree height 14 (2^14 one-time leaves per key).
    TargetSumXmss.Params public constant SIG_PARAMS = TargetSumXmss.W16_V32_H14;

    address public immutable entryPoint;

    bytes32 public signerKey;
    uint64 public keyEpoch;
    bool internal _initialized;
    address public recoveryModule;

    mapping(uint256 epochAndWord => uint256 bits) internal _usedLeaves;

    event SignerChanged(bytes32 indexed newKey, uint64 indexed epoch, address indexed by);
    event RecoveryModuleChanged(address indexed module);
    event LeafUsed(uint64 indexed epoch, uint256 leafIndex);

    error AlreadyInitialized();
    error NotEntryPoint();
    error NotEntryPointOrSelf();
    error NotSelf();
    error NotRecoveryModule();
    error ZeroKey();

    constructor(address entryPoint_) {
        entryPoint = entryPoint_;
        _initialized = true;
    }

    /// @notice One-time setup, called by the factory in the deploying transaction. `key` may be zero
    ///         for an account that will enrol its first key by email; `moduleInit`, if non-empty, is
    ///         called on `module` from this account (for example `EmailRecoveryModule.configure`).
    function initialize(bytes32 key, address module, bytes calldata moduleInit) external {
        if (_initialized) revert AlreadyInitialized();
        _initialized = true;
        if (key != bytes32(0)) _setSigner(key);
        if (module != address(0)) {
            recoveryModule = module;
            emit RecoveryModuleChanged(module);
            if (moduleInit.length != 0) _call(module, 0, moduleInit);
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
        validationData = _validateSignature(userOpHash, userOp.signature);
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
    ///         The module being removed is told, so a pending change it holds cannot revive if it is
    ///         enabled again; a module that reverts on the hook cannot block its removal.
    function setRecoveryModule(address module, bytes calldata moduleInit) external {
        if (msg.sender != address(this)) revert NotSelf();
        address old = recoveryModule;
        recoveryModule = module;
        emit RecoveryModuleChanged(module);
        if (old != address(0) && old != module) {
            (bool ok,) = old.call(abi.encodeCall(IRecoveryModule.onModuleRemoved, ()));
            ok;
        }
        if (module != address(0) && moduleInit.length != 0) _call(module, 0, moduleInit);
    }

    /// @inheritdoc IRecoverableAccount
    function setSignerFromModule(bytes32 newKey) external {
        if (msg.sender != recoveryModule || msg.sender == address(0)) revert NotRecoveryModule();
        _setSigner(newKey);
    }

    function isLeafUsed(uint64 epoch, uint256 leafIndex) external view returns (bool) {
        (uint256 slotKey, uint256 bit) = _leafSlot(epoch, leafIndex);
        return _usedLeaves[slotKey] & bit != 0;
    }

    // ---------------------------------------------------------------- internal

    function _validateSignature(bytes32 message, bytes calldata signature) internal returns (uint256) {
        bytes32 key = signerKey;
        if (key == bytes32(0)) return SIG_VALIDATION_FAILED;
        // Never reverts; `leafIndex < 2^14` whenever `valid`.
        (bool valid, uint256 leafIndex) = TargetSumXmss.verifyEncoded(SIG_PARAMS, key, message, signature);
        if (!valid) return SIG_VALIDATION_FAILED;
        uint64 epoch = keyEpoch;
        (uint256 slotKey, uint256 bit) = _leafSlot(epoch, leafIndex);
        uint256 bits = _usedLeaves[slotKey];
        if (bits & bit != 0) return SIG_VALIDATION_FAILED;
        _usedLeaves[slotKey] = bits | bit;
        // `TargetSumXmss.verifyEncoded` is an internal pure library function, not an external call.
        // forge-lint: disable-next-line(reentrancy-events)
        emit LeafUsed(epoch, leafIndex);
        return 0;
    }

    function _leafSlot(uint64 epoch, uint256 leafIndex) internal pure returns (uint256 slotKey, uint256 bit) {
        slotKey = (uint256(epoch) << 192) | (leafIndex >> 8);
        bit = 1 << (leafIndex & 0xff);
    }

    function _setSigner(bytes32 newKey) internal {
        if (newKey == bytes32(0)) revert ZeroKey();
        uint64 epoch = keyEpoch + 1;
        signerKey = newKey;
        keyEpoch = epoch;
        emit SignerChanged(newKey, epoch, msg.sender);
    }

    function _onlyEntryPointOrSelf() internal view {
        if (msg.sender != entryPoint && msg.sender != address(this)) revert NotEntryPointOrSelf();
    }

    function _call(address target, uint256 value, bytes memory data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}
