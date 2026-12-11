// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IERC1271} from "openzeppelin/interfaces/IERC1271.sol";
import {IEntryPoint} from "openzeppelin/interfaces/IERC4337.sol";
import {MessageHashUtils} from "openzeppelin/utils/cryptography/MessageHashUtils.sol";

import {HashSigAccount} from "../src/HashSigAccount.sol";
import {PackedUserOperation} from "../src/interfaces/IAccount.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";

/// @title OwnerSignaturesTest
/// @notice The account as an owner of other contracts, with real leanSPHINCS signatures from keys
///         derived from a (test-only) passkey PRF output by the Rust signer
///         (`crates/mze-sign/tests/owner.rs`): ERC-1271 through ERC-7739 for an app's EIP-712 struct
///         (flat and nested) and for a personal-sign message, and ERC-7821 user operations that rotate the
///         key and move the account to an ERC-7913 verifier.
/// @dev The signatures bind the account's address, so the account is placed at the fixture's address
///      as the factory's ERC-1167 clone of the implementation, as in `EndToEndDkim.t.sol`.
contract OwnerSignaturesTest is Test {
    using stdJson for string;

    bytes4 private constant MAGIC = IERC1271.isValidSignature.selector;
    bytes4 private constant INVALID = 0xffffffff;

    string private json;
    MockEntryPoint private entryPoint;
    HashSigAccount private account;
    address private recipient;

    function setUp() public {
        json = vm.readFile("test/fixtures/owner-signatures.json");
        vm.chainId(json.readUint(".chainId"));
        deployCodeTo("MockEntryPoint.sol:MockEntryPoint", json.readAddress(".entryPoint"));
        entryPoint = MockEntryPoint(payable(json.readAddress(".entryPoint")));
        HashSigAccount implementation = new HashSigAccount(IEntryPoint(address(entryPoint)), address(0));
        account = _placeClone(implementation, json.readAddress(".account"));
        account.initialize(json.readBytes32(".key0.signerKey"), address(0), "");
        recipient = json.readAddress(".recipient");
        vm.deal(address(account), 1 ether);

        assertEq(json.readBytes32(".key0.signerKey"), keccak256(json.readBytes(".key0.publicKey")));
        (, string memory name, string memory version,,,,) = account.eip712Domain();
        assertEq(name, "HashSigAccount");
        assertEq(version, "1");
    }

    /// An app's EIP-712 digest of a struct, computed here from its fields, is signed by the account
    /// through ERC-7739's nested `TypedDataSign`.
    function test_TypedDataSignature() public view {
        bytes32 hash = _grantHash();
        assertEq(hash, json.readBytes32(".typedData.hash"));
        bytes memory sig = json.readBytes(".typedData.signature");
        assertEq(account.isValidSignature(hash, sig), MAGIC);
        // Another digest, or the bare inner signature, is refused.
        assertEq(account.isValidSignature(hash ^ bytes32(uint256(1)), sig), INVALID);
        assertEq(account.isValidSignature(hash, _slice(sig, 0, 5704)), INVALID);
        // A byte changed anywhere: the leanSPHINCS signature, the separator, the contents or the type.
        uint256[5] memory offsets = [uint256(100), 5704 + 3, 5704 + 32 + 3, 5704 + 64 + 3, sig.length - 1];
        for (uint256 i = 0; i < offsets.length; ++i) {
            bytes memory bad = bytes.concat(sig);
            bad[offsets[i]] ^= 0x01;
            assertEq(account.isValidSignature(hash, bad), INVALID);
        }
    }

    /// A personal-sign (EIP-191) message hash, signed through ERC-7739's `PersonalSign`.
    function test_PersonalSignSignature() public view {
        bytes32 hash =
            MessageHashUtils.toEthSignedMessageHash(bytes(json.readString(".personalSign.message")));
        assertEq(hash, json.readBytes32(".personalSign.hash"));
        bytes memory sig = json.readBytes(".personalSign.signature");
        assertEq(account.isValidSignature(hash, sig), MAGIC);
        assertEq(account.isValidSignature(hash ^ bytes32(uint256(1)), sig), INVALID);
        // A signature of the hash itself (as a user operation would be) is not a 1271 signature of it.
        bytes32 h = json.readBytes32(".ops[0].userOpHash");
        assertEq(account.isValidSignature(h, json.readBytes(".ops[0].signature")), INVALID);
    }

    /// The same signatures are refused by another account with the same key.
    function test_SignaturesBindTheAccount() public {
        HashSigAccount other = _placeClone(HashSigAccount(payable(_implementation())), address(0xA11CE2));
        other.initialize(json.readBytes32(".key0.signerKey"), address(0), "");
        assertEq(other.signerKey(), account.signerKey());
        assertEq(other.isValidSignature(_grantHash(), json.readBytes(".typedData.signature")), INVALID);
        assertEq(
            other.isValidSignature(
                json.readBytes32(".personalSign.hash"), json.readBytes(".personalSign.signature")
            ),
            INVALID
        );
    }

    /// Key 0 sends 1 wei and rotates to key 1 in one ERC-7821 batch; then key 1 signs and key 0 no longer does,
    /// for user operations and for ERC-1271.
    function test_RotateByBatch() public {
        entryPoint.handleOp(_op(0));
        assertEq(account.signerKey(), json.readBytes32(".key1.signerKey"));
        assertEq(recipient.balance, 1);
        entryPoint.handleOp(_op(1));
        assertEq(recipient.balance, 2);
        PackedUserOperation memory retired = _op(2);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(retired);
        assertEq(account.isValidSignature(_grantHash(), json.readBytes(".typedData.signature")), INVALID);
    }

    /// A struct that uses another struct: its ERC-7739 contents type lists every type sorted by name, so
    /// `Action` comes first and the descriptor names `Permit` explicitly.
    function test_NestedTypedDataSignature() public view {
        string memory contentsType = json.readString(".nestedTypedData.contentsType");
        string memory contentsName = json.readString(".nestedTypedData.contentsName");
        assertEq(json.readString(".nestedTypedData.descriptor"), string.concat(contentsType, contentsName));
        bytes32 actionHash = keccak256(
            abi.encode(
                keccak256("Action(address target,bytes32 scope)"),
                json.readAddress(".nestedTypedData.target"),
                json.readBytes32(".typedData.scope")
            )
        );
        bytes32 permitHash = keccak256(
            abi.encode(
                keccak256(bytes(json.readString(".nestedTypedData.appType"))),
                actionHash,
                uint64(json.readUint(".typedData.expiry"))
            )
        );
        assertEq(permitHash, json.readBytes32(".nestedTypedData.contentsHash"));
        bytes32 hash = MessageHashUtils.toTypedDataHash(_appSeparator(), permitHash);
        assertEq(hash, json.readBytes32(".nestedTypedData.hash"));

        bytes memory sig = json.readBytes(".nestedTypedData.signature");
        assertEq(account.isValidSignature(hash, sig), MAGIC);
        assertEq(account.isValidSignature(hash ^ bytes32(uint256(1)), sig), INVALID);
        // The same signature with an implicit-mode descriptor (the name dropped) is refused.
        bytes memory implicit =
            abi.encodePacked(_slice(sig, 0, 5704 + 64), contentsType, uint16(bytes(contentsType).length));
        assertEq(account.isValidSignature(hash, implicit), INVALID);
    }

    /// Key 1 moves the account to key 2 under an ERC-7913 verifier (the leanSPHINCS one, deployed
    /// on its own); key 2 then signs through it, and the same key framed as the built-in scheme is refused.
    function test_MoveToVerifier() public {
        address verifier = json.readAddress(".key2.verifier");
        deployCodeTo("LeanSphincsVerifier.sol:LeanSphincsVerifier", verifier);
        bytes memory key2 = json.readBytes(".key2.publicKey");
        assertEq(json.readBytes32(".key2.signerKey"), account.keyOf(verifier, key2));
        assertEq(json.readBytes32(".key2.signerKey"), keccak256(abi.encode(verifier, keccak256(key2))));

        entryPoint.handleOp(_op(0));
        entryPoint.handleOp(_op(1));
        entryPoint.handleOp(_op(3));
        assertEq(account.signerKey(), json.readBytes32(".key2.signerKey"));
        entryPoint.handleOp(_op(4));
        assertEq(recipient.balance, 3);

        PackedUserOperation memory builtIn = _op(5);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.ValidationFailed.selector, 1));
        entryPoint.handleOp(builtIn);
    }

    function _appSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("CommunityPassport"),
                keccak256("1"),
                block.chainid,
                json.readAddress(".typedData.app")
            )
        );
    }

    function _grantHash() private view returns (bytes32) {
        bytes32 appSeparator = _appSeparator();
        assertEq(appSeparator, json.readBytes32(".typedData.appSeparator"));
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(bytes(json.readString(".typedData.contentsType"))),
                json.readAddress(".typedData.grantee"),
                json.readBytes32(".typedData.scope"),
                uint64(json.readUint(".typedData.expiry"))
            )
        );
        assertEq(structHash, json.readBytes32(".typedData.contentsHash"));
        return MessageHashUtils.toTypedDataHash(appSeparator, structHash);
    }

    function _op(uint256 i) private view returns (PackedUserOperation memory op) {
        string memory p = string.concat(".ops[", vm.toString(i), "]");
        op.sender = address(account);
        op.nonce = json.readUint(string.concat(p, ".nonce"));
        op.callData = json.readBytes(string.concat(p, ".callData"));
        op.signature = json.readBytes(string.concat(p, ".signature"));
        assertEq(entryPoint.getUserOpHash(op), json.readBytes32(string.concat(p, ".userOpHash")));
    }

    function _implementation() private view returns (address impl) {
        bytes memory code = address(account).code;
        assembly ("memory-safe") {
            impl := shr(96, mload(add(code, 0x2a)))
        }
    }

    function _placeClone(HashSigAccount implementation, address where) private returns (HashSigAccount) {
        vm.etch(
            where,
            abi.encodePacked(
                hex"363d3d373d3d3d363d73", address(implementation), hex"5af43d82803e903d91602b57fd5bf3"
            )
        );
        return HashSigAccount(payable(where));
    }

    function _slice(bytes memory b, uint256 from, uint256 to) private pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = b[from + i];
        }
    }
}
