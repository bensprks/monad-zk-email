// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KeyStore} from "./KeyStore.sol";
import {DkimNames} from "./DkimNames.sol";

/// @title DkimPublicInputs
/// @notice Layout v2 of the `uint32[]` public inputs of the DKIM email statement, and the Subject
///         command it binds. Every element is a canonical KoalaBear element (`< 2^31 - 2^24 + 1`).
/// @dev The statement: there is an email whose DKIM-Signature (rsa-sha256, e = 65537) verifies under
///      the RSA-2048 modulus N, with `d=` = domain and `s=` = selector, over signed headers H, whose
///      From address A satisfies commitment = EmailCommit(salt, A), whose Subject value (after
///      relaxed canonicalization) hashes to commandHash under SHA-256, and nullifier =
///      EmailNullifier(salt, SHA-256(H)). See `docs/public-inputs.md` for each rule.
///
///      EmailCommit(salt, A)    = SHA-256("MZEC" || 00000002 || salt[32] || len(A)[1] || A zero padded to 120)
///      EmailNullifier(salt, h) = SHA-256("MZEN" || 00000002 || salt[32] || h[32])
///
///      | offset | count | field          | encoding                                           |
///      |--------|-------|----------------|----------------------------------------------------|
///      | 0      | 187   | modulus N      | 11-bit limbs, least significant first              |
///      | 187    | 1     | domain length  | 1..63                                              |
///      | 188    | 21    | domain bytes   | 3 bytes per element, big-endian, zero padded       |
///      | 209    | 1     | selector length| 1..63                                              |
///      | 210    | 21    | selector bytes | as domain                                          |
///      | 231    | 16    | commitment     | SHA-256 as 16-bit limbs, most significant first    |
///      | 247    | 16    | commandHash    | SHA-256 as 16-bit limbs, most significant first    |
///      | 263    | 16    | nullifier      | SHA-256 as 16-bit limbs, most significant first    |
library DkimPublicInputs {
    bytes32 internal constant LAYOUT_ID = keccak256("monad-zk-email.dkim-public-inputs.v2");

    uint256 internal constant MODULUS_LIMBS = 187;
    uint256 internal constant LIMB_BITS = 11;
    uint256 internal constant NAME_ELEMS = 21;

    uint256 internal constant OFF_MODULUS = 0;
    uint256 internal constant OFF_DOMAIN_LEN = 187;
    uint256 internal constant OFF_DOMAIN = 188;
    uint256 internal constant OFF_SELECTOR_LEN = 209;
    uint256 internal constant OFF_SELECTOR = 210;
    uint256 internal constant OFF_COMMITMENT = 231;
    uint256 internal constant OFF_COMMAND_HASH = 247;
    uint256 internal constant OFF_NULLIFIER = 263;
    uint256 internal constant COUNT = 279;

    struct Statement {
        bytes modulus;
        bytes domain;
        bytes selector;
        bytes32 commitment;
        bytes32 commandHash;
        bytes32 nullifier;
    }

    error BadModulusLength();
    error BadInputsLength();

    function encode(Statement memory s) internal pure returns (uint32[] memory inputs) {
        inputs = new uint32[](COUNT);
        write(inputs, s);
    }

    /// @notice Writes the statement into `inputs` (at least `COUNT` elements).
    function write(uint32[] memory inputs, Statement memory s) internal pure {
        if (inputs.length < COUNT) revert BadInputsLength();
        writeModulus(inputs, OFF_MODULUS, s.modulus);
        writeName(inputs, OFF_DOMAIN_LEN, s.domain);
        writeName(inputs, OFF_SELECTOR_LEN, s.selector);
        writeHash16(inputs, OFF_COMMITMENT, s.commitment);
        writeHash16(inputs, OFF_COMMAND_HASH, s.commandHash);
        writeHash16(inputs, OFF_NULLIFIER, s.nullifier);
    }

    /// @notice Writes a 256-byte big-endian modulus as 187 limbs of 11 bits, least significant first:
    ///         limb i holds bits [11 i, 11 i + 11) of N. The verifier evaluates N(gamma) from these.
    /// @dev Word-aligned: N is read as eight 256-bit words, word k holding bits [256 k, 256 k + 256)
    ///      (k = 0 is the last 32 bytes). A limb whose bits straddle words k and k + 1 (bit offset in
    ///      word k above 245) takes its high bits from word k + 1. Limb 186 holds bits 2046..2047 only.
    ///      Nothing outside the 256 data bytes is read.
    function writeModulus(uint32[] memory inputs, uint256 offset, bytes memory modulus) internal pure {
        if (modulus.length != KeyStore.MODULUS_BYTES) revert BadModulusLength();
        if (inputs.length < offset + MODULUS_LIMBS) revert BadInputsLength();
        assembly ("memory-safe") {
            let src := add(modulus, 0x20)
            let dst := add(add(inputs, 0x20), shl(5, offset))
            for { let i := 0 } lt(i, 187) { i := add(i, 1) } {
                let b := mul(i, 11)
                let k := shr(8, b)
                let off := and(b, 0xff)
                // Word k sits at byte offset 32 (7 - k) of the big-endian encoding.
                let v := shr(off, mload(add(src, shl(5, sub(7, k)))))
                if and(gt(off, 245), lt(k, 7)) {
                    v := or(v, shl(sub(256, off), mload(add(src, shl(5, sub(6, k))))))
                }
                mstore(add(dst, shl(5, i)), and(v, 0x7ff))
            }
        }
    }

    /// @notice Writes `[len, packed bytes...]`: one length element, then 21 elements of 3 bytes each,
    ///         big-endian, zero padded.
    function writeName(uint32[] memory inputs, uint256 offset, bytes memory name) internal pure {
        DkimNames.validate(name);
        if (inputs.length < offset + 1 + NAME_ELEMS) revert BadInputsLength();
        assembly ("memory-safe") {
            let n := mload(name)
            let dst := add(add(inputs, 0x20), shl(5, offset))
            mstore(dst, n)
            dst := add(dst, 0x20)
            // The name as 64 zero-padded bytes w0 || w1 (n <= 63). Allocations are whole words, so
            // both loads stay inside the name's allocation.
            let w0 := mload(add(name, 0x20))
            let w1 := 0
            switch lt(n, 32)
            case 1 { w0 := and(w0, not(shr(shl(3, n), not(0)))) }
            default {
                if gt(n, 32) {
                    w1 := and(mload(add(name, 0x40)), not(shr(shl(3, sub(n, 32)), not(0))))
                }
            }
            // Elements 0..9: bytes [3k, 3k + 3) of w0.
            for { let k := 0 } lt(k, 10) { k := add(k, 1) } {
                mstore(add(dst, shl(5, k)), and(shr(shl(3, sub(29, mul(3, k))), w0), 0xffffff))
            }
            // Element 10: bytes 30, 31 of w0 and byte 0 of w1.
            mstore(add(dst, 0x140), or(shl(8, and(w0, 0xffff)), shr(248, w1)))
            // Elements 11..20: bytes [3k - 32, 3k - 29) of w1.
            for { let k := 11 } lt(k, 21) { k := add(k, 1) } {
                mstore(add(dst, shl(5, k)), and(shr(shl(3, sub(61, mul(3, k))), w1), 0xffffff))
            }
        }
    }

    /// @notice Writes a 32-byte hash as 16 limbs of 16 bits, most significant first: limb i is the
    ///         big-endian uint16 at bytes [2i, 2i + 2). Every limb is < 2^16 < p, and any bytes32 has
    ///         exactly one encoding.
    function writeHash16(uint32[] memory inputs, uint256 offset, bytes32 h) internal pure {
        if (inputs.length < offset + 16) revert BadInputsLength();
        assembly ("memory-safe") {
            let dst := add(add(inputs, 0x20), shl(5, offset))
            for { let i := 0 } lt(i, 16) { i := add(i, 1) } {
                mstore(add(dst, shl(5, i)), and(shr(sub(240, shl(4, i)), h), 0xffff))
            }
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

    /// @dev Lowercase hex of the low `nBytes` bytes of `value`, two characters per byte.
    function _hex(uint256 value, uint256 nBytes) private pure returns (bytes memory out) {
        out = new bytes(2 * nBytes);
        assembly ("memory-safe") {
            // "0123456789abcdef" at scratch bytes 0x1f..0x2e, so mload(d) ends in the character for d.
            mstore(0x0f, 0x30313233343536373839616263646566)
            let o := add(add(out, 0x20), shl(1, nBytes))
            for { let i := 0 } lt(i, nBytes) { i := add(i, 1) } {
                o := sub(o, 2)
                mstore8(add(o, 1), mload(and(value, 15)))
                mstore8(o, mload(and(shr(4, value), 15)))
                value := shr(8, value)
            }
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
