// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DkimPublicInputs} from "../src/lib/DkimPublicInputs.sol";
import {DkimNames} from "../src/lib/DkimNames.sol";
import {DkimPublicInputsRef} from "./reference/DkimPublicInputsRef.sol";

contract DkimPublicInputsHarness {
    function encode(DkimPublicInputs.Statement memory s) external pure returns (uint32[] memory) {
        return DkimPublicInputs.encode(s);
    }
}

contract DkimPublicInputsTest is Test {
    DkimPublicInputsHarness internal h = new DkimPublicInputsHarness();

    /// @notice Differential check against the Rust witness generator (`crates/mze-dkim`): same
    ///         Subject command, command hash, commitment and nullifier preimages and 279-element
    ///         public-input vector.
    function test_MatchesRustFixture() public view {
        _checkFixture("test/fixtures/dkim-statement.json");
        _checkFixture("test/fixtures/dkim-statement-quoted.json");
    }

    function _checkFixture(string memory path) internal view {
        string memory j = vm.readFile(path);
        bytes32 newKey = vm.parseJsonBytes32(j, ".newKey");
        address account = vm.parseJsonAddress(j, ".account");
        uint256 chainId = vm.parseJsonUint(j, ".chainId");
        uint256 nonce = vm.parseJsonUint(j, ".nonce");
        uint256 expiry = vm.parseJsonUint(j, ".expiry");
        address module = vm.parseJsonAddress(j, ".module");

        bytes memory cmd = DkimPublicInputs.command(newKey, account, chainId, nonce, expiry, module);
        assertEq(string(cmd), vm.parseJsonString(j, ".command"));
        bytes32 cmdHash = DkimPublicInputs.commandHash(newKey, account, chainId, nonce, expiry, module);
        assertEq(cmdHash, vm.parseJsonBytes32(j, ".commandHash"));

        uint32[] memory got = h.encode(
            DkimPublicInputs.Statement({
                modulus: vm.parseJsonBytes(j, ".modulus"),
                domain: bytes(vm.parseJsonString(j, ".domain")),
                selector: bytes(vm.parseJsonString(j, ".selector")),
                commitment: vm.parseJsonBytes32(j, ".commitment"),
                commandHash: cmdHash,
                nullifier: vm.parseJsonBytes32(j, ".nullifier")
            })
        );
        uint256[] memory want = vm.parseJsonUintArray(j, ".publicInputs");
        assertEq(got.length, want.length);
        assertEq(got.length, DkimPublicInputs.COUNT);
        assertEq(want.length, DkimPublicInputs.COUNT);
        for (uint256 i = 0; i < want.length; ++i) {
            assertEq(uint256(got[i]), want[i], string.concat("public input ", vm.toString(i)));
        }
    }

    /// @notice The commitment and nullifier preimages documented in the layout reproduce the
    ///         fixture's values under the SHA-256 precompile.
    function test_CommitmentAndNullifierPreimages() public view {
        _checkPreimages("test/fixtures/dkim-statement.json");
        _checkPreimages("test/fixtures/dkim-statement-quoted.json");
    }

    function _checkPreimages(string memory path) internal view {
        string memory j = vm.readFile(path);
        bytes32 salt = vm.parseJsonBytes32(j, ".salt");
        bytes memory addr = bytes(vm.parseJsonString(j, ".fromAddress"));
        bytes memory padded = new bytes(120);
        for (uint256 i = 0; i < addr.length; ++i) {
            padded[i] = addr[i];
        }
        bytes memory commitPre = abi.encodePacked("MZEC", uint32(2), salt, uint8(addr.length), padded);
        assertEq(commitPre.length, 161);
        assertEq(sha256(commitPre), vm.parseJsonBytes32(j, ".commitment"));
        bytes memory nullPre =
            abi.encodePacked("MZEN", uint32(2), salt, vm.parseJsonBytes32(j, ".headerDigest"));
        assertEq(nullPre.length, 72);
        assertEq(sha256(nullPre), vm.parseJsonBytes32(j, ".nullifier"));
    }

    /// @notice Every limb is < 2^16 and the 16 limbs recompose to the hash.
    function testFuzz_Hash16Recomposes(bytes32 hash) public pure {
        uint32[] memory out = new uint32[](16);
        DkimPublicInputs.writeHash16(out, 0, hash);
        uint256 w;
        for (uint256 i = 0; i < 16; ++i) {
            assertLt(out[i], 1 << 16);
            w = (w << 16) | out[i];
        }
        assertEq(bytes32(w), hash);
    }

    function test_LayoutId() public pure {
        assertEq(DkimPublicInputs.LAYOUT_ID, keccak256("monad-zk-email.dkim-public-inputs.v2"));
        assertEq(DkimPublicInputs.OFF_NULLIFIER + 16, DkimPublicInputs.COUNT);
    }

    /// @notice The 187 limbs recompose to the modulus for any 2048-bit value.
    function testFuzz_ModulusLimbsRecompose(bytes32[8] memory words) public pure {
        bytes memory m = abi.encodePacked(words);
        m[0] = m[0] | 0x80;
        uint32[] memory limbs = new uint32[](DkimPublicInputs.MODULUS_LIMBS);
        DkimPublicInputs.writeModulus(limbs, 0, m);

        // Rebuild 8 big-endian words from the limbs.
        uint256[8] memory w;
        for (uint256 i = 0; i < DkimPublicInputs.MODULUS_LIMBS; ++i) {
            assertLt(limbs[i], 1 << 11);
            for (uint256 b = 0; b < 11; ++b) {
                uint256 bit = 11 * i + b;
                if ((limbs[i] >> b) & 1 == 1) {
                    assertLt(bit, 2048);
                    w[7 - bit / 256] |= 1 << (bit % 256);
                }
            }
        }
        for (uint256 k = 0; k < 8; ++k) {
            bytes32 expected;
            assembly ("memory-safe") {
                expected := mload(add(m, add(0x20, mul(k, 0x20))))
            }
            assertEq(bytes32(w[k]), expected);
        }
    }

    // ---------------------------------------------------------------- optimized vs reference

    function testFuzz_ModulusMatchesReference(bytes32[8] memory words) public pure {
        bytes memory m = abi.encodePacked(words);
        uint32[] memory got = new uint32[](DkimPublicInputs.MODULUS_LIMBS);
        DkimPublicInputs.writeModulus(got, 0, m);
        assertEq(abi.encode(got), abi.encode(DkimPublicInputsRef.modulusLimbs(m)));
    }

    function testFuzz_NameMatchesReference(uint256 seed, uint256 len) public pure {
        bytes memory alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-._";
        len = bound(len, 1, DkimNames.MAX_BYTES);
        bytes memory name = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            name[i] = alphabet[uint256(keccak256(abi.encode(seed, i))) % alphabet.length];
        }
        uint32[] memory got = new uint32[](22);
        DkimPublicInputs.writeName(got, 0, name);
        assertEq(abi.encode(got), abi.encode(DkimPublicInputsRef.name(name)));
    }

    function testFuzz_NameIgnoresBytesPastItsEnd(uint256 len, bytes32 junk) public pure {
        len = bound(len, 1, DkimNames.MAX_BYTES);
        bytes memory name = new bytes(64);
        for (uint256 i = 0; i < 64; ++i) {
            name[i] = i < len ? bytes1("a") : junk[i % 32];
        }
        assembly ("memory-safe") {
            mstore(name, len)
        }
        uint32[] memory got = new uint32[](22);
        DkimPublicInputs.writeName(got, 0, name);
        assertEq(abi.encode(got), abi.encode(DkimPublicInputsRef.name(name)));
    }

    function testFuzz_InvalidNameByteRejected(uint8 c) public {
        bool allowed =
            (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d || c == 0x2e || c == 0x5f;
        bytes memory name = abi.encodePacked("ab", bytes1(c), "cd");
        if (!allowed) vm.expectRevert(DkimNames.InvalidDkimName.selector);
        this.writeNameExternal(name);
    }

    function testFuzz_CommandMatchesReference(
        bytes32 newKey,
        address account,
        uint256 chainId,
        uint256 nonce,
        uint256 expiry,
        address module
    ) public pure {
        assertEq(
            DkimPublicInputs.command(newKey, account, chainId, nonce, expiry, module),
            DkimPublicInputsRef.command(newKey, account, chainId, nonce, expiry, module)
        );
    }

    function test_NamePacking() public pure {
        uint32[] memory out = new uint32[](22);
        DkimPublicInputs.writeName(out, 0, "abcd");
        assertEq(out[0], 4);
        assertEq(out[1], 0x616263);
        assertEq(out[2], 0x640000);
        assertEq(out[21], 0);
    }

    function test_Hash16() public pure {
        uint32[] memory out = new uint32[](16);
        DkimPublicInputs.writeHash16(out, 0, bytes32(uint256(0xabcd) << 240 | 0x1234));
        assertEq(out[0], 0xabcd);
        assertEq(out[15], 0x1234);
    }

    function test_DecimalAndZero() public pure {
        bytes memory c = DkimPublicInputs.command(bytes32(0), address(0), 0, 0, 0, address(0));
        assertEq(
            string(c),
            "monad-zk-email: set key 0x0000000000000000000000000000000000000000000000000000000000000000 for account 0x0000000000000000000000000000000000000000 on chain 0 nonce 0 expires 0 via 0x0000000000000000000000000000000000000000"
        );
    }

    function test_NameLimit() public {
        bytes memory long = new bytes(64);
        for (uint256 i = 0; i < 64; ++i) {
            long[i] = "a";
        }
        vm.expectRevert(DkimNames.InvalidDkimName.selector);
        this.writeNameExternal(long);
    }

    function writeNameExternal(bytes memory name) external pure {
        uint32[] memory out = new uint32[](22);
        DkimPublicInputs.writeName(out, 0, name);
    }
}
