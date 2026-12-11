// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {ERC4337Utils} from "openzeppelin/account/utils/ERC4337Utils.sol";
import {IEntryPoint, IEntryPointNonces} from "openzeppelin/interfaces/IERC4337.sol";
import {PackedUserOperation} from "openzeppelin/interfaces/IERC4337.sol";
import {MessageHashUtils} from "openzeppelin/utils/cryptography/MessageHashUtils.sol";

import {EmailRecoveryModule} from "../src/EmailRecoveryModule.sol";
import {HashSigAccount} from "../src/HashSigAccount.sol";
import {HashSigAccountFactory} from "../src/HashSigAccountFactory.sol";
import {Base} from "./Base.t.sol";
import {Exec} from "./lib/Exec.sol";
import {MockErc7913Verifier} from "./mocks/MockErc7913Verifier.sol";
import {MockLeanSphincsVerifier} from "./mocks/MockLeanSphincsVerifier.sol";
import {SponsorPaymaster} from "./mocks/SponsorPaymaster.sol";

/// @notice `EntryPoint.getUserOpHash`, over OpenZeppelin's (ABI-identical) `PackedUserOperation`.
interface IUserOpHash {
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
}

/// @title EntryPointV09Test
/// @notice The account under the reference EntryPoint v0.9 (eth-infinitism/account-abstraction at
///         v0.9.0), deployed at its canonical address: deployment from `initCode` through the factory,
///         prefunding, the EIP-712 user operation hash, a paymaster, bundler fees and nonces.
/// @dev leanSPHINCS is the mock (`MockLeanSphincsVerifier`), so user operations can be signed here
///      after the EntryPoint fixes their hash; real signatures are covered by `OwnerSignatures.t.sol`.
contract EntryPointV09Test is Base {
    IEntryPoint private constant EP = ERC4337Utils.ENTRYPOINT_V09;
    bytes32 private constant USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,"
        "bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );

    address payable private bundler;
    address private recipient;
    bytes32 private key;

    function setUp() public override {
        super.setUp();
        // The reference EntryPoint's constructor (which creates its `SenderCreator`) runs at the
        // canonical address, so its EIP-712 domain is the real one.
        vm.etch(address(EP), type(EntryPoint).creationCode);
        (bool ok, bytes memory runtime) = address(EP).call("");
        require(ok, "EntryPoint constructor");
        vm.etch(address(EP), runtime);

        factory = new HashSigAccountFactory(new HashSigAccount(EP, address(new MockLeanSphincsVerifier())));
        bundler = payable(makeAddr("bundler"));
        recipient = makeAddr("recipient");
        key = pqKey("alice");
    }

    /// The first user operation deploys the account from `initCode` (the factory, with the recovery
    /// module configured), pays its own prefund and runs a transfer; the bundler is paid.
    function test_DeploysFromInitCode() public {
        bytes memory moduleInit = abi.encodeCall(EmailRecoveryModule.configure, (commitment, RECOVERY_DELAY));
        address sender = factory.getAddress(key, address(module), moduleInit, bytes32(0));
        assertEq(sender.code.length, 0);
        vm.deal(sender, 1 ether);

        PackedUserOperation memory op = _op(sender, Exec.one(recipient, 0.1 ether, ""));
        op.initCode = abi.encodePacked(
            address(factory),
            abi.encodeCall(
                HashSigAccountFactory.createAccount, (key, address(module), moduleInit, bytes32(0))
            )
        );
        _handle(_signed(op, key));

        HashSigAccount account = HashSigAccount(payable(sender));
        assertEq(account.signerKey(), key);
        assertEq(address(account.entryPoint()), address(EP));
        assertEq(account.recoveryModule(), address(module));
        assertEq(module.configOf(sender).emailCommitment, commitment);
        assertEq(recipient.balance, 0.1 ether);
        assertGt(bundler.balance, 0);
        // What the bundler got, and the deposit left over, came out of the account.
        assertEq(sender.balance + EP.balanceOf(sender) + bundler.balance, 0.9 ether);
        assertEq(IEntryPointNonces(address(EP)).getNonce(sender, 0), 1);
    }

    /// A paymaster sponsors the user operation: the account pays only the value it sends.
    function test_SponsoredByPaymaster() public {
        HashSigAccount account = newAccount(key, bytes32(0));
        vm.deal(address(account), 1 ether);
        SponsorPaymaster paymaster = new SponsorPaymaster(address(account));
        paymaster.deposit{value: 1 ether}();

        PackedUserOperation memory op = _op(address(account), Exec.one(recipient, 0.1 ether, ""));
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        _handle(_signed(op, key));

        assertEq(recipient.balance, 0.1 ether);
        assertEq(address(account).balance, 0.9 ether);
        assertEq(EP.balanceOf(address(account)), 0);
        assertEq(EP.balanceOf(address(paymaster)) + bundler.balance, 1 ether);
        assertGt(bundler.balance, 0);
    }

    /// The account moves to an ERC-7913 verifier by user operation; the new key then signs and the old
    /// one is refused with the EntryPoint's signature error, as is a replayed signature.
    function test_MovesSchemeAndRefusesOldKey() public {
        HashSigAccount account = newAccount(key, bytes32(0));
        vm.deal(address(account), 1 ether);
        MockErc7913Verifier verifier = new MockErc7913Verifier();
        bytes memory newPublicKey = "another scheme's public key";
        bytes32 newKey = account.keyOf(address(verifier), newPublicKey);

        _handle(
            _signed(
                _op(
                    address(account),
                    Exec.one(address(account), 0, abi.encodeCall(HashSigAccount.setSigner, (newKey)))
                ),
                key
            )
        );
        assertEq(account.signerKey(), newKey);

        PackedUserOperation memory op = _op(address(account), Exec.one(recipient, 1, ""));
        PackedUserOperation memory stale = _signed(op, key);
        _expectFailedOp("AA24 signature error");
        _handle(stale);

        op.signature = verifier.sign(address(verifier), newPublicKey, _hash(op));
        _handle(op);
        assertEq(recipient.balance, 1);

        // The same signed operation again: its nonce is spent.
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
    }

    /// The EntryPoint's hash is EIP-712 over its domain ("ERC4337", "1", chain, EntryPoint); the
    /// account signs it as given and binds nothing else.
    function test_UserOpHashIsEip712() public {
        HashSigAccount account = newAccount(key, bytes32(0));
        PackedUserOperation memory op = _op(address(account), Exec.one(recipient, 1, ""));
        op.initCode = hex"c0ffee";
        op.paymasterAndData = abi.encodePacked(address(0xFA), uint128(1), uint128(2), hex"beef");
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("ERC4337"),
                keccak256("1"),
                block.chainid,
                address(EP)
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(
                USEROP_TYPEHASH,
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        assertEq(_hash(op), MessageHashUtils.toTypedDataHash(domain, structHash));
    }

    function _op(address sender, bytes memory callData) private view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = IEntryPointNonces(address(EP)).getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32(uint256(2_000_000) << 128 | 500_000);
        op.preVerificationGas = 300_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | 2 gwei);
    }

    function _signed(PackedUserOperation memory op, bytes32 signer)
        private
        view
        returns (PackedUserOperation memory)
    {
        op.signature = sign(signer, _hash(op));
        return op;
    }

    function _hash(PackedUserOperation memory op) private view returns (bytes32) {
        return IUserOpHash(address(EP)).getUserOpHash(op);
    }

    function _handle(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        // The EntryPoint takes bundles only from an EOA (`msg.sender == tx.origin`).
        vm.prank(bundler, bundler);
        EP.handleOps(ops, bundler);
    }

    function _expectFailedOp(string memory reason) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }
}
