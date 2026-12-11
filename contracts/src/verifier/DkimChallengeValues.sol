// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "monad-pq-zk/fields/KoalaBear5.sol";
import {BasePolyEval} from "monad-pq-zk/stark/BasePolyEval.sol";
import {UniStarkVerifier} from "monad-pq-zk/stark/UniStarkVerifier.sol";
import {IDkimEmailVerifier} from "../interfaces/IDkimEmailVerifier.sol";
import {DkimNames} from "../lib/DkimNames.sol";
import {DkimPublicInputs} from "../lib/DkimPublicInputs.sol";

/// @title DkimChallengeValues
/// @notice Challenge-value hook of the DKIM email AIR (`crates/mze-air`), public-input layout v2
///         (279 elements, `docs/public-inputs.md`):
///         `[N(gamma), RLC(domain), RLC(selector)]` with `N(gamma) = sum_j n_j gamma^j` over the 187
///         11-bit modulus limbs and `RLC(b) = gamma^len + sum_i b_i gamma^(len-1-i)` over the name
///         bytes. It also rejects public inputs that are not in their canonical encoding.
abstract contract DkimChallengeValues is UniStarkVerifier, IDkimEmailVerifier {
    using KoalaBear5 for EF5;

    uint256 internal constant OFF_DOMAIN = 187;
    uint256 internal constant OFF_SELECTOR = 209;
    /// @dev The commitment, Subject hash and nullifier: 48 SHA-256 limbs of 16 bits.
    uint256 internal constant OFF_DIGESTS = 231;
    uint256 internal constant NUM_PUBLIC = 279;
    uint256 internal constant LIMBS = 187;
    uint256 internal constant NAME_ELEMS = 21;
    uint256 internal constant MAX_NAME = 63;

    /// @dev 0x8b74c4f6
    error NonCanonicalPublicInput();

    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {}

    /// @inheritdoc IDkimEmailVerifier
    function publicInputLayout() external pure returns (bytes32) {
        return DkimPublicInputs.LAYOUT_ID;
    }

    function _challengeValues(uint256[] memory pv, EF5[] memory challenges)
        internal
        pure
        virtual
        override
        returns (EF5[] memory values)
    {
        if (pv.length != NUM_PUBLIC) revert NonCanonicalPublicInput();
        // Limbs below 2^11 are what the RSA chip's no-wraparound bound assumes; a 2048-bit modulus
        // has a top limb of 2 or 3, and an RSA modulus is odd.
        uint256 badLimb;
        for (uint256 j = 0; j < LIMBS; ++j) {
            badLimb |= pv[j] >> 11;
        }
        if (badLimb != 0 || pv[LIMBS - 1] < 2 || pv[LIMBS - 1] > 3 || pv[0] & 1 == 0) {
            revert NonCanonicalPublicInput();
        }
        // The AIR pins digest limbs only modulo 2^32 (two limbs per word); 16-bit limbs make them
        // canonical.
        uint256 badDigest;
        for (uint256 k = OFF_DIGESTS; k < NUM_PUBLIC; ++k) {
            badDigest |= pv[k] >> 16;
        }
        if (badDigest != 0) revert NonCanonicalPublicInput();
        BasePolyEval.Powers memory t = BasePolyEval.powers(challenges[0], 16);
        values = new EF5[](3);
        values[0] = BasePolyEval.evalWords(t, pv, 0, LIMBS);
        values[1] = _nameRlc(pv, OFF_DOMAIN, t);
        values[2] = _nameRlc(pv, OFF_SELECTOR, t);
    }

    /// @dev Horner RLC (seeded with 1) of a name field: `len` in 1..63, then 21 elements of three
    ///      big-endian bytes each, every byte below `len` in `DkimNames.ALLOWED`, zero beyond `len`.
    function _nameRlc(uint256[] memory pv, uint256 off, BasePolyEval.Powers memory t)
        private
        pure
        returns (EF5)
    {
        uint256 len = pv[off];
        if (len == 0 || len > MAX_NAME) revert NonCanonicalPublicInput();
        uint256[] memory rev = new uint256[](len);
        for (uint256 e = 0; e < NAME_ELEMS; ++e) {
            uint256 v = pv[off + 1 + e];
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (v >= 1 << 24) revert NonCanonicalPublicInput();
            for (uint256 b = 0; b < 3; ++b) {
                uint256 i = 3 * e + b;
                uint256 byteVal = (v >> (16 - 8 * b)) & 0xff;
                if (i < len) {
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    if ((DkimNames.ALLOWED >> byteVal) & 1 == 0) revert NonCanonicalPublicInput();
                    rev[len - 1 - i] = byteVal;
                } else if (byteVal != 0) {
                    revert NonCanonicalPublicInput();
                }
            }
        }
        return BasePolyEval.pow(t, len).add(BasePolyEval.evalWords(t, rev, 0, len));
    }
}
