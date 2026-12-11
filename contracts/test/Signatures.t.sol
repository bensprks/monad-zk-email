// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IERC7913SignatureVerifier} from "openzeppelin/interfaces/IERC7913.sol";

import {LeanSphincsVerifier} from "../src/LeanSphincsVerifier.sol";
import {LeanSphincsVectors} from "./lib/LeanSphincsVectors.sol";
import {AccountSignatureHarness} from "./lib/AccountSignatureHarness.sol";

/// @notice The account's signature check (built-in scheme) on upstream's Python-signed vectors, and
///         `LeanSphincsVerifier` on the Rust signer's signatures.
contract SignaturesTest is Test {
    using LeanSphincsVectors for LeanSphincsVectors.Vector;

    AccountSignatureHarness internal h;

    function setUp() public {
        h = new AccountSignatureHarness();
    }

    /// The ERC-7913 verifier on the Rust signer's signatures of 32-byte hashes: key `P || root`,
    /// signature the bare leanSPHINCS signature.
    function test_Erc7913VerifyOnRustSignatures() public {
        string memory json = vm.readFile("test/fixtures/lean-sphincs-userops.json");
        bytes memory key = vm.parseJsonBytes(json, ".publicKey");
        LeanSphincsVerifier v = new LeanSphincsVerifier();
        for (uint256 i = 0; i < 3; ++i) {
            string memory entry = string.concat(".signatures[", vm.toString(i), "]");
            bytes32 hash = vm.parseJsonBytes32(json, string.concat(entry, ".userOpHash"));
            bytes memory sig = _from(vm.parseJsonBytes(json, string.concat(entry, ".signature")), 58);
            assertEq(v.verify(key, hash, sig), IERC7913SignatureVerifier.verify.selector);
            assertEq(v.verify(key, hash ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
            assertEq(v.verify(bytes.concat(key, hex"00"), hash, sig), bytes4(0xffffffff));
            assertEq(v.verify(abi.encodePacked(keccak256("other"), bytes4(0)), hash, sig), bytes4(0xffffffff));
            assertEq(v.verify(key, hash, bytes.concat(sig, hex"00")), bytes4(0xffffffff));
        }
    }

    function _from(bytes memory b, uint256 start) internal pure returns (bytes memory out) {
        out = new bytes(b.length - start);
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = b[start + i];
        }
    }

    /// The Python reference signer's signatures verify through the account's framing; another
    /// message or another key is refused.
    function test_UpstreamVectorsVerify() public {
        LeanSphincs standalone = new LeanSphincs();
        for (uint256 i = 0; i < LeanSphincsVectors.COUNT; ++i) {
            LeanSphincsVectors.Vector memory v = LeanSphincsVectors.load(i);
            bytes memory sig = v.accountSignature();
            bytes32 key = v.key();
            assertTrue(standalone.verify(v.P, v.root, v.m0, v.m1, v.sig));
            assertTrue(h.check(key, v.m0, v.m1, sig));
            assertFalse(h.check(key, v.m0 ^ bytes32(uint256(1)), v.m1, sig));
            assertFalse(h.check(key, v.m0, v.m1 ^ bytes32(uint256(1) << 224), sig));
            // Vectors 0, 1 and 2, 3 are two keys: a signature by one key is refused by the other.
            LeanSphincsVectors.Vector memory w = LeanSphincsVectors.load(i ^ 2);
            assertFalse(h.check(key, w.m0, w.m1, w.accountSignature()));
        }
    }

    /// Every byte of the account signature, section by section, with one bit flipped; every bit of
    /// the message; the length one byte shorter and one longer: each is refused.
    function test_StructuredMutationsRejected() public view {
        LeanSphincsVectors.Vector memory v = LeanSphincsVectors.load(0);
        bytes32 key = v.key();
        bytes memory sig = v.accountSignature();
        assertTrue(h.check(key, v.m0, v.m1, sig));

        (string[] memory names, uint256[] memory starts) = _sections();
        uint256 flips;
        for (uint256 s = 0; s < names.length; ++s) {
            uint256 end = s + 1 < starts.length ? starts[s + 1] : sig.length;
            for (uint256 i = starts[s]; i < end; ++i) {
                bytes1 bit = bytes1(uint8(1 << (i % 8)));
                sig[i] ^= bit;
                if (h.check(key, v.m0, v.m1, sig)) revert(string.concat("accepted: ", names[s]));
                sig[i] ^= bit;
                ++flips;
            }
        }
        assertEq(flips, 5704);
        for (uint256 i = 0; i < 256; ++i) {
            assertFalse(h.check(key, v.m0 ^ bytes32(uint256(1) << i), v.m1, sig));
        }
        for (uint256 i = 224; i < 256; ++i) {
            assertFalse(h.check(key, v.m0, v.m1 ^ bytes32(uint256(1) << i), sig));
        }
        assertFalse(h.check(key, v.m0, v.m1, bytes.concat(sig, hex"00")));
        bytes memory shorter = bytes.concat(sig);
        assembly ("memory-safe") {
            mstore(shorter, sub(mload(shorter), 1))
        }
        assertFalse(h.check(key, v.m0, v.m1, shorter));
        assertTrue(h.check(key, v.m0, v.m1, sig));
    }

    /// The sections of the account signature `verifier || keyLength || P || root || sig`: the scheme
    /// and key length; the public key; R; 16 FORS trees of a secret and ten path
    /// nodes; three hypertree layers (bottom first, heights 5, 5, 18) of a counter, 36 WOTS chains and
    /// a path.
    function _sections() internal pure returns (string[] memory names, uint256[] memory starts) {
        uint256 n = 5 + 16 * 11 + 3 + 3 * 36 + (5 + 5 + 18);
        names = new string[](n);
        starts = new uint256[](n);
        uint256 k;
        uint256 offset;
        k = _section(names, starts, k, "verifier", offset);
        offset += 20;
        k = _section(names, starts, k, "key length", offset);
        offset += 2;
        k = _section(names, starts, k, "P", offset);
        offset += 18;
        k = _section(names, starts, k, "root", offset);
        offset += 18;
        k = _section(names, starts, k, "R", offset);
        offset += 18;
        for (uint256 t = 0; t < 16; ++t) {
            k = _section(names, starts, k, string.concat("FORS ", vm.toString(t), " secret"), offset);
            offset += 18;
            for (uint256 j = 0; j < 10; ++j) {
                k = _section(
                    names, starts, k, string.concat("FORS ", vm.toString(t), " path ", vm.toString(j)), offset
                );
                offset += 18;
            }
        }
        uint8[3] memory heights = [5, 5, 18];
        uint256[3] memory counters;
        for (uint256 l = 0; l < 3; ++l) {
            string memory layer = string.concat("layer ", vm.toString(l), " ");
            counters[l] = offset;
            k = _section(names, starts, k, string.concat(layer, "counter"), offset);
            offset += 4;
            for (uint256 c = 0; c < 36; ++c) {
                k = _section(names, starts, k, string.concat(layer, "chain ", vm.toString(c)), offset);
                offset += 18;
            }
            for (uint256 j = 0; j < heights[l]; ++j) {
                k = _section(names, starts, k, string.concat(layer, "path ", vm.toString(j)), offset);
                offset += 18;
            }
        }
        assertEq(k, n);
        assertEq(offset, 5704);
        // The counters sit where upstream's tests put them: 3186, 3928 and 4670 bytes into `sig`.
        assertEq(counters[0], 58 + 3186);
        assertEq(counters[1], 58 + 3928);
        assertEq(counters[2], 58 + 4670);
    }

    function _section(
        string[] memory names,
        uint256[] memory starts,
        uint256 k,
        string memory name,
        uint256 offset
    ) internal pure returns (uint256) {
        names[k] = name;
        starts[k] = offset;
        return k + 1;
    }
}
