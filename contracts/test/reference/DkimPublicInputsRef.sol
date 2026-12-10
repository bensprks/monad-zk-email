// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title DkimPublicInputsRef
/// @notice Plain bit- and byte-level reference encoders for `DkimPublicInputs`, written for
///         obviousness rather than gas. Tests and Halmos checks compare the optimized library against
///         these.
library DkimPublicInputsRef {
    /// @notice Limb i = sum over j < 11 of bit (11 i + j) of N, shifted by j; bits above 2047 are zero.
    function modulusLimbs(bytes memory m) internal pure returns (uint32[] memory limbs) {
        require(m.length == 256);
        limbs = new uint32[](187);
        for (uint256 i = 0; i < 187; ++i) {
            uint256 limb;
            for (uint256 j = 0; j < 11; ++j) {
                uint256 bit = 11 * i + j;
                if (bit < 2048) limb |= ((uint256(uint8(m[255 - bit / 8])) >> (bit % 8)) & 1) << j;
            }
            limbs[i] = uint32(limb);
        }
    }

    /// @notice [len, 21 elements of 3 big-endian bytes each, zero padded].
    function name(bytes memory n) internal pure returns (uint32[] memory out) {
        out = new uint32[](22);
        out[0] = uint32(n.length);
        for (uint256 k = 0; k < 21; ++k) {
            uint256 v;
            for (uint256 j = 0; j < 3; ++j) {
                uint256 idx = 3 * k + j;
                v = (v << 8) | (idx < n.length ? uint8(n[idx]) : 0);
            }
            out[1 + k] = uint32(v);
        }
    }

    function hash16(bytes32 h) internal pure returns (uint32[] memory out) {
        out = new uint32[](16);
        for (uint256 i = 0; i < 16; ++i) {
            out[i] = uint32(uint8(h[2 * i])) << 8 | uint32(uint8(h[2 * i + 1]));
        }
    }

    function command(
        bytes32 newKey,
        address account,
        uint256 chainId,
        uint256 nonce,
        uint256 expiry,
        address module
    ) internal pure returns (bytes memory) {
        return bytes(
            string.concat(
                "monad-zk-email: set key 0x",
                hexOf(uint256(newKey), 32),
                " for account 0x",
                hexOf(uint160(account), 20),
                " on chain ",
                decOf(chainId),
                " nonce ",
                decOf(nonce),
                " expires ",
                decOf(expiry),
                " via 0x",
                hexOf(uint160(module), 20)
            )
        );
    }

    function hexOf(uint256 value, uint256 nBytes) internal pure returns (string memory) {
        bytes memory out = new bytes(2 * nBytes);
        for (uint256 i = 0; i < 2 * nBytes; ++i) {
            uint256 nibble = (value >> (4 * (2 * nBytes - 1 - i))) & 0xf;
            out[i] = bytes1(uint8(nibble < 10 ? 48 + nibble : 87 + nibble));
        }
        return string(out);
    }

    function decOf(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        bytes memory rev = new bytes(78);
        uint256 n;
        while (value != 0) {
            rev[n++] = bytes1(uint8(48 + value % 10));
            value /= 10;
        }
        bytes memory out = new bytes(n);
        for (uint256 i = 0; i < n; ++i) {
            out[i] = rev[n - 1 - i];
        }
        return string(out);
    }
}
