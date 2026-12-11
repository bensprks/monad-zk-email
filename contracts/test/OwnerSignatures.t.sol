// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";

import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {ILeanSphincsVerifier} from "../src/interfaces/ILeanSphincsVerifier.sol";

/// @notice The account as an owner contract, with no ERC-4337: real leanSPHINCS signatures, from keys
///         derived from a passkey PRF output, for `isValidSignature` and `executeWithSig`.
/// @dev `test/fixtures/owner-signatures.json` is written by `UPDATE_FIXTURES=1 cargo test -p mze-sign`
///      (`crates/mze-sign/tests/owner.rs`). Its messages name a fixed account address and chain, so the
///      account is the factory's ERC-1167 clone of the implementation, written there with `vm.etch`.
contract OwnerSignaturesTest is Test {
    string private constant FIXTURE = "test/fixtures/owner-signatures.json";
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes4 private constant INVALID = 0xffffffff;
    address private constant RELAYER = address(0x5E1A7E);

    string private json;
    HashSigAccount private implementation;
    HashSigAccount private account;
    bytes32 private key0;
    bytes32 private key1;

    function setUp() public {
        json = vm.readFile(FIXTURE);
        vm.chainId(vm.parseJsonUint(json, ".chainId"));
        vm.warp(1_800_000_000);
        // No EntryPoint: the account is driven only by relayed batches and asked about signatures.
        implementation = new HashSigAccount(address(0), ILeanSphincsVerifier(address(0)));
        key0 = vm.parseJsonBytes32(json, ".key0.signerKey");
        key1 = vm.parseJsonBytes32(json, ".key1.signerKey");
        account = _placeAccount(vm.parseJsonAddress(json, ".account"), key0);
        vm.deal(address(account), 1 ether);
    }

    function _placeAccount(address where, bytes32 key) private returns (HashSigAccount a) {
        vm.etch(
            where,
            abi.encodePacked(
                hex"363d3d373d3d3d363d73", address(implementation), hex"5af43d82803e903d91602b57fd5bf3"
            )
        );
        a = HashSigAccount(payable(where));
        a.initialize(key, address(0), "");
    }

    function _batch(uint256 i)
        private
        view
        returns (HashSigAccount.Call[] memory calls, uint256 nonce, uint256 deadline, bytes memory sig)
    {
        string memory b = string.concat(".batches[", vm.toString(i), "]");
        uint256 n = _count(b);
        calls = new HashSigAccount.Call[](n);
        for (uint256 j = 0; j < n; ++j) {
            string memory c = string.concat(b, ".calls[", vm.toString(j), "]");
            calls[j] = HashSigAccount.Call({
                target: vm.parseJsonAddress(json, string.concat(c, ".target")),
                value: uint256(vm.parseJsonBytes32(json, string.concat(c, ".value"))),
                data: vm.parseJsonBytes(json, string.concat(c, ".data"))
            });
        }
        nonce = vm.parseJsonUint(json, string.concat(b, ".nonce"));
        deadline = vm.parseJsonUint(json, string.concat(b, ".deadline"));
        sig = vm.parseJsonBytes(json, string.concat(b, ".signature"));
    }

    function _count(string memory b) private view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(b, ".calls[", vm.toString(n), "]"))) ++n;
    }

    function _relay(uint256 i) private {
        (HashSigAccount.Call[] memory calls, uint256 nonce, uint256 deadline, bytes memory sig) = _batch(i);
        vm.prank(RELAYER);
        account.executeWithSig(calls, nonce, deadline, sig);
    }

    // ---------------------------------------------------------------- keys from a passkey

    function test_KeysComeFromThePasskeyFixture() public view {
        assertEq(account.signerKey(), key0);
        assertTrue(key0 != key1);
        assertEq(vm.parseJsonBytes32(json, ".prfSalt"), sha256("monad-zk-email.leansphincs.prf.v1"));
        assertEq(
            vm.parseJsonBytes32(json, ".key0.seed"),
            sha256(abi.encodePacked("MZES", uint32(1), vm.parseJsonBytes32(json, ".prfOutput"), uint32(0)))
        );
        assertEq(
            vm.parseJsonBytes32(json, ".key1.seed"),
            sha256(abi.encodePacked("MZES", uint32(1), vm.parseJsonBytes32(json, ".prfOutput"), uint32(1)))
        );
        assertEq(keccak256(vm.parseJsonBytes(json, ".key0.publicKey")), key0);
    }

    // ---------------------------------------------------------------- ERC-1271

    function test_IsValidSignatureAcceptsTheKeysSignature() public view {
        bytes32 hash = vm.parseJsonBytes32(json, ".signedHash.hash");
        assertEq(account.signedHashMessage(hash), vm.parseJsonBytes32(json, ".signedHash.m0"));
        assertEq(account.isValidSignature(hash, vm.parseJsonBytes(json, ".signedHash.signature")), MAGIC);
    }

    function test_IsValidSignatureBindsHashTagAccountAndChain() public {
        bytes32 hash = vm.parseJsonBytes32(json, ".signedHash.hash");
        bytes memory sig = vm.parseJsonBytes(json, ".signedHash.signature");

        assertEq(account.isValidSignature(bytes32(uint256(hash) ^ 1), sig), INVALID);
        // The same key's signature of the same 32 bytes, tagged as a user operation.
        assertEq(
            account.isValidSignature(hash, vm.parseJsonBytes(json, ".signedHash.userOpSignature")), INVALID
        );
        // Another account of the same key.
        HashSigAccount other = _placeAccount(address(0xa11ce2), key0);
        assertEq(other.isValidSignature(hash, sig), INVALID);
        // Another chain.
        vm.chainId(1);
        assertEq(account.isValidSignature(hash, sig), INVALID);
    }

    function test_IsValidSignatureRejectsMutations() public view {
        bytes32 hash = vm.parseJsonBytes32(json, ".signedHash.hash");
        bytes memory sig = vm.parseJsonBytes(json, ".signedHash.signature");
        // One bit in the key, the first and last signature bytes, and a byte in every 512.
        for (uint256 i = 0; i < sig.length; i += (i < 36 ? 35 : 512)) {
            bytes memory bad = bytes.concat(sig);
            bad[i] ^= 0x01;
            assertEq(account.isValidSignature(hash, bad), INVALID);
        }
        bytes memory last = bytes.concat(sig);
        last[last.length - 1] ^= 0x80;
        assertEq(account.isValidSignature(hash, last), INVALID);
        assertEq(account.isValidSignature(hash, bytes.concat(sig, hex"00")), INVALID);
    }

    // ---------------------------------------------------------------- relayed batches

    function test_ExecuteMessageMatchesFixture() public view {
        for (uint256 i = 0; i < 3; ++i) {
            (HashSigAccount.Call[] memory calls, uint256 nonce, uint256 deadline,) = _batch(i);
            string memory b = string.concat(".batches[", vm.toString(i), "]");
            assertEq(keccak256(abi.encode(calls)), vm.parseJsonBytes32(json, string.concat(b, ".callsHash")));
            assertEq(
                this.executeMessageOf(calls, nonce, deadline),
                vm.parseJsonBytes32(json, string.concat(b, ".m0"))
            );
        }
    }

    /// @dev `executeMessage` takes calldata; a call through `this` provides it.
    function executeMessageOf(HashSigAccount.Call[] calldata calls, uint256 nonce, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return account.executeMessage(calls, nonce, deadline);
    }

    /// Key 0 pays and rotates to key 1 in one relayed batch; key 1's batch, signed with a lower
    /// nonce, runs after it; key 0 is then retired.
    function test_RelayedBatchesRotateAndRetire() public {
        address recipient = vm.parseJsonAddress(json, ".recipient");

        _relay(0);
        assertEq(recipient.balance, 1);
        assertEq(account.signerKey(), key1);
        assertTrue(account.isNonceSpent(7));
        assertFalse(account.isNonceSpent(3));

        (HashSigAccount.Call[] memory calls, uint256 nonce, uint256 deadline, bytes memory sig) = _batch(0);
        vm.expectRevert(HashSigAccount.NonceAlreadySpent.selector);
        account.executeWithSig(calls, nonce, deadline, sig);

        _relay(1);
        assertEq(recipient.balance, 2);

        (calls, nonce, deadline, sig) = _batch(2);
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, nonce, deadline, sig);
        assertFalse(account.isNonceSpent(nonce));
    }

    function test_RelayedBatchBindsEveryField() public {
        _relay(0); // rotates to key 1
        (HashSigAccount.Call[] memory calls, uint256 nonce, uint256 deadline, bytes memory sig) = _batch(1);

        calls[0].value = 2;
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, nonce, deadline, sig);
        calls[0].value = 1;

        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, nonce + 1, deadline, sig);
        vm.expectRevert(HashSigAccount.InvalidSignature.selector);
        account.executeWithSig(calls, nonce, deadline - 1, sig);

        vm.warp(deadline + 1);
        vm.expectRevert(HashSigAccount.SignatureExpired.selector);
        account.executeWithSig(calls, nonce, deadline, sig);

        vm.warp(deadline);
        account.executeWithSig(calls, nonce, deadline, sig);
    }

    function test_NoEntryPoint() public {
        assertEq(account.entryPoint(), address(0));
        PackedUserOperation memory op;
        vm.expectRevert(HashSigAccount.NotEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(HashSigAccount.NotEntryPointOrSelf.selector);
        account.execute(address(1), 0, "");
    }
}
