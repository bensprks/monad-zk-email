// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PublicInputs} from "monad-pq-zk/stark/PublicInputs.sol";
import {KeyStore} from "./KeyStore.sol";
import {DkimNames} from "./DkimNames.sol";

/// @title DkimPublicInputs
/// @notice Layout v1 of the `uint32[]` public inputs of the DKIM email statement, and the Subject
///         command it binds. Every element is a canonical KoalaBear element (`< 2^31 - 2^24 + 1`).
/// @dev The statement: there is an email whose DKIM-Signature (rsa-sha256, e = 65537) verifies under
///      the RSA-2048 modulus N, with `d=` = domain and `s=` = selector, whose From address A
///      satisfies commitment = EmailCommit(salt, A), whose Subject value (after relaxed
///      canonicalization) hashes to commandHash under SHA-256, and nullifier =
///      EmailNullifier(salt, signature). See `docs/public-inputs.md` for each rule.
///
///      | offset | count | field          | encoding                                           |
///      |--------|-------|----------------|----------------------------------------------------|
///      | 0      | 187   | modulus N      | 11-bit limbs, least significant first              |
///      | 187    | 1     | domain length  | 1..63                                              |
///      | 188    | 21    | domain bytes   | 3 bytes per element, big-endian, zero padded       |
///      | 209    | 1     | selector length| 1..63                                              |
///      | 210    | 21    | selector bytes | as domain                                          |
///      | 231    | 8     | commitment     | Rescue-24 digest lanes, lane 0 first               |
///      | 239    | 16    | commandHash    | SHA-256 as 16-bit limbs, most significant first    |
///      | 255    | 8     | nullifier      | Rescue-24 digest lanes, lane 0 first               |
library DkimPublicInputs {
    bytes32 internal constant LAYOUT_ID = keccak256("monad-zk-email.dkim-public-inputs.v1");

    uint256 internal constant MODULUS_LIMBS = 187;
    uint256 internal constant LIMB_BITS = 11;
    uint256 internal constant NAME_ELEMS = 21;

    uint256 internal constant OFF_MODULUS = 0;
    uint256 internal constant OFF_DOMAIN_LEN = 187;
    uint256 internal constant OFF_DOMAIN = 188;
    uint256 internal constant OFF_SELECTOR_LEN = 209;
    uint256 internal constant OFF_SELECTOR = 210;
    uint256 internal constant OFF_COMMITMENT = 231;
    uint256 internal constant OFF_COMMAND_HASH = 239;
    uint256 internal constant OFF_NULLIFIER = 255;
    uint256 internal constant COUNT = 263;

    struct Statement {
        bytes modulus;
        bytes domain;
        bytes selector;
        bytes32 commitment;
        bytes32 commandHash;
        bytes32 nullifier;
    }

    error BadModulusLength();

    function encode(Statement memory s) internal pure returns (uint32[] memory inputs) {
        inputs = new uint32[](COUNT);
        writeModulus(inputs, OFF_MODULUS, s.modulus);
        writeName(inputs, OFF_DOMAIN_LEN, s.domain);
        writeName(inputs, OFF_SELECTOR_LEN, s.selector);
        PublicInputs.writeDigest(inputs, OFF_COMMITMENT, s.commitment);
        writeHash16(inputs, OFF_COMMAND_HASH, s.commandHash);
        PublicInputs.writeDigest(inputs, OFF_NULLIFIER, s.nullifier);
    }

    /// @notice Writes a 256-byte big-endian modulus as 187 limbs of 11 bits, least significant first:
    ///         limb i holds bits [11 i, 11 i + 11) of N. The verifier evaluates N(gamma) from these.
    function writeModulus(uint32[] memory inputs, uint256 offset, bytes memory modulus) internal pure {
        if (modulus.length != KeyStore.MODULUS_BYTES) revert BadModulusLength();
        unchecked {
            for (uint256 i = 0; i < MODULUS_LIMBS; ++i) {
                uint256 bit = i * LIMB_BITS;
                // Byte index (from the big-endian start) of the last byte that holds bit `bit`.
                uint256 hi = KeyStore.MODULUS_BYTES - 1 - (bit >> 3);
                uint256 w;
                // Load the 32 bytes ending at byte `hi`; bit `bit` is then at position `bit & 7`.
                // For `hi < 2` the word reaches into the length prefix, so the top limb is masked
                // to the bits below 2048.
                assembly ("memory-safe") {
                    w := mload(add(modulus, add(hi, 1)))
                }
                uint256 limb = (w >> (bit & 7)) & 0x7ff;
                if (bit + LIMB_BITS > 2048) limb &= (1 << (2048 - bit)) - 1;
                // forge-lint: disable-next-line(unsafe-typecast)
                inputs[offset + i] = uint32(limb);
            }
        }
    }

    /// @notice Writes `[len, packed bytes...]`: one length element, then 21 elements of 3 bytes each.
    function writeName(uint32[] memory inputs, uint256 offset, bytes memory name) internal pure {
        DkimNames.validate(name);
        uint256 n = name.length;
        // forge-lint: disable-next-line(unsafe-typecast)
        inputs[offset] = uint32(n);
        for (uint256 k = 0; k < NAME_ELEMS; ++k) {
            uint256 v;
            for (uint256 j = 0; j < 3; ++j) {
                uint256 idx = 3 * k + j;
                v = (v << 8) | (idx < n ? uint8(name[idx]) : 0);
            }
            // forge-lint: disable-next-line(unsafe-typecast)
            inputs[offset + 1 + k] = uint32(v);
        }
    }

    /// @notice Writes a 32-byte hash as 16 limbs of 16 bits, most significant first.
    function writeHash16(uint32[] memory inputs, uint256 offset, bytes32 h) internal pure {
        uint256 w = uint256(h);
        for (uint256 i = 0; i < 16; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            inputs[offset + i] = uint32(w >> (240 - 16 * i)) & 0xffff;
        }
    }

    // ---------------------------------------------------------------- Subject command

    /// @notice The exact Subject the owner sends, after relaxed header canonicalization:
    ///         `monad-zk-email: set key 0x<key> for account 0x<account> on chain <chainId>
    ///         nonce <nonce> expires <expiry> via 0x<module>` (one line, single spaces, lowercase hex,
    ///         decimal integers without leading zeros).
    function command(
        bytes32 newKey,
        address account,
        uint256 chainId,
        uint256 nonce,
        uint256 expiry,
        address module
    ) internal pure returns (bytes memory) {
        // Fixed literals separate the variable parts, and decimals contain no spaces, so the text
        // parses back uniquely.
        // forge-lint: disable-start(encode-packed-collision)
        return abi.encodePacked(
            "monad-zk-email: set key 0x",
            _hex(uint256(newKey), 32),
            " for account 0x",
            _hex(uint160(account), 20),
            " on chain ",
            _dec(chainId),
            " nonce ",
            _dec(nonce),
            " expires ",
            _dec(expiry),
            " via 0x",
            _hex(uint160(module), 20)
        );
        // forge-lint: disable-end(encode-packed-collision)
    }

    function commandHash(
        bytes32 newKey,
        address account,
        uint256 chainId,
        uint256 nonce,
        uint256 expiry,
        address module
    ) internal pure returns (bytes32) {
        return sha256(command(newKey, account, chainId, nonce, expiry, module));
    }

    function _hex(uint256 value, uint256 nBytes) private pure returns (bytes memory out) {
        out = new bytes(2 * nBytes);
        bytes16 digits = "0123456789abcdef";
        for (uint256 i = 2 * nBytes; i > 0; --i) {
            out[i - 1] = digits[value & 0xf];
            value >>= 4;
        }
    }

    function _dec(uint256 value) private pure returns (bytes memory out) {
        if (value == 0) return "0";
        uint256 len;
        for (uint256 v = value; v != 0; v /= 10) {
            ++len;
        }
        out = new bytes(len);
        for (uint256 i = len; i > 0; --i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            out[i - 1] = bytes1(uint8(48 + value % 10));
            value /= 10;
        }
    }
}
