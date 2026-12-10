// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice TEST ONLY. A `TargetSumXmss` `W16_V32_H14` signer whose keys have real one-time leaves
///         only at indices `0 .. leaves - 1`: every subtree above them is a fixed filler value
///         instead of the hash of 2^14 leaves, so a key generates in a few thousand hashes. Its
///         signatures are genuine signatures under the key's root, and the account verifies them
///         with the production library. Hashing and encodings follow `monad-pq-zk`'s
///         `TargetSumXmssRef`; secrets are derived from a label, so keys are public.
library TestXmss {
    uint256 internal constant CHAINS = 32;
    uint256 internal constant CHAIN_END = 15; // 2^4 - 1
    uint256 internal constant TARGET = 272;
    uint256 internal constant HEIGHT = 14;
    uint256 internal constant SIGNATURE_LENGTH = 32 * (4 + CHAINS + HEIGHT);

    struct Key {
        bytes32 seed;
        bytes32 skSeed;
        bytes32 prfKey;
        bytes32 root;
        uint256 leaves;
        bytes32[] paths; // leaf * HEIGHT + level
    }

    error UnknownLeaf(uint256 leaf, uint256 leaves);

    /// @notice Generates the key for `label` with `leaves` (a power of two, at most 2^14) usable
    ///         leaves into `key`, and returns its public key `keccak256(seed || root)`.
    function generate(Key storage key, string memory label, uint256 leaves)
        internal
        returns (bytes32 publicKey)
    {
        require(leaves != 0 && leaves & (leaves - 1) == 0 && leaves <= 1 << HEIGHT, "leaves");
        bytes32 master = keccak256(abi.encodePacked("monad-zk-email test key ", label));
        bytes32 seed = keccak256(abi.encodePacked("monad-pq target-sum xmss public parameter", master));
        bytes32 skSeed = keccak256(abi.encodePacked("monad-pq target-sum xmss chain secrets", master));
        key.seed = seed;
        key.skSeed = skSeed;
        key.prfKey = keccak256(abi.encodePacked("monad-pq target-sum xmss randomness", master));
        key.leaves = leaves;

        bytes32[] memory level = new bytes32[](leaves);
        bytes32[] memory pk = new bytes32[](CHAINS);
        for (uint256 ep = 0; ep < leaves; ++ep) {
            for (uint256 i = 0; i < CHAINS; ++i) {
                pk[i] = _chain(seed, ep, i, 0, CHAIN_END, _secret(skSeed, ep, i));
            }
            level[ep] = keccak256(abi.encodePacked(seed, _tweakTree(0, ep), pk));
        }

        bytes32[] memory paths = new bytes32[](leaves * HEIGHT);
        for (uint256 l = 0; l < HEIGHT; ++l) {
            uint256 width = level.length;
            for (uint256 ep = 0; ep < leaves; ++ep) {
                uint256 sib = (ep >> l) ^ 1;
                paths[ep * HEIGHT + l] = sib < width ? level[sib] : _filler(seed, l);
            }
            bytes32[] memory next = new bytes32[](width > 1 ? width / 2 : 1);
            for (uint256 j = 0; j < next.length; ++j) {
                bytes32 right = 2 * j + 1 < width ? level[2 * j + 1] : _filler(seed, l);
                next[j] = _node(seed, l + 1, j, level[2 * j], right);
            }
            level = next;
        }
        key.root = level[0];
        key.paths = paths;
        publicKey = keccak256(abi.encodePacked(seed, level[0]));
    }

    /// @notice `IHashSigVerifier`'s encoding of a signature on `message` with one-time leaf `ep`.
    function sign(Key storage key, uint256 ep, bytes32 message) internal view returns (bytes memory sig) {
        if (ep >= key.leaves) revert UnknownLeaf(ep, key.leaves);
        bytes32 seed = key.seed;
        bytes32 r;
        uint256 digest;
        for (uint256 counter = 0;; ++counter) {
            require(counter < 1 << 16, "no codeword");
            r = keccak256(abi.encodePacked(key.prfKey, uint32(ep), uint32(counter), message));
            digest = uint256(keccak256(abi.encodePacked(seed, bytes32((uint256(2) << 248) | ep), r, message)));
            uint256 sum;
            for (uint256 i = 0; i < CHAINS; ++i) {
                sum += (digest >> (252 - 4 * i)) & 15;
            }
            if (sum == TARGET) break;
        }
        sig = new bytes(SIGNATURE_LENGTH);
        _put(sig, 0, seed);
        _put(sig, 1, key.root);
        _put(sig, 2, bytes32(ep));
        _put(sig, 3, r);
        for (uint256 i = 0; i < CHAINS; ++i) {
            uint256 x = (digest >> (252 - 4 * i)) & 15;
            _put(sig, 4 + i, _chain(seed, ep, i, 0, x, _secret(key.skSeed, ep, i)));
        }
        for (uint256 l = 0; l < HEIGHT; ++l) {
            _put(sig, 4 + CHAINS + l, key.paths[ep * HEIGHT + l]);
        }
    }

    function _secret(bytes32 skSeed, uint256 ep, uint256 i) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(skSeed, uint32(ep), uint32(i)));
    }

    function _chain(bytes32 seed, uint256 ep, uint256 i, uint256 start, uint256 steps, bytes32 y)
        private
        pure
        returns (bytes32)
    {
        for (uint256 pos = start + 1; pos <= start + steps; ++pos) {
            bytes32 tweak = bytes32((ep << 32) | (i << 16) | pos);
            assembly ("memory-safe") {
                let f := mload(0x40)
                mstore(f, seed)
                mstore(add(f, 0x20), tweak)
                mstore(add(f, 0x40), y)
                y := keccak256(f, 0x60)
            }
        }
        return y;
    }

    function _tweakTree(uint256 level, uint256 index) private pure returns (bytes32) {
        return bytes32((uint256(1) << 248) | (level << 32) | index);
    }

    function _node(bytes32 seed, uint256 level, uint256 index, bytes32 left, bytes32 right)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(seed, _tweakTree(level, index), left, right));
    }

    /// @dev Stands in for the root of a subtree with no usable leaves.
    function _filler(bytes32 seed, uint256 level) private pure returns (bytes32) {
        return keccak256(abi.encodePacked("filler", seed, level));
    }

    function _put(bytes memory sig, uint256 k, bytes32 w) private pure {
        assembly ("memory-safe") {
            mstore(add(add(sig, 0x20), shl(5, k)), w)
        }
    }
}
