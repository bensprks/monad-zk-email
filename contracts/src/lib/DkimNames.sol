// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title DkimNames
/// @notice Canonical form of a DKIM signing domain (`d=`) and selector (`s=`).
/// @dev Both are DNS names and compare case-insensitively, so the canonical form is lowercase ASCII
///      letters, digits, `-`, `.` and `_`, 1 to `MAX_BYTES` bytes. The registry, the recovery
///      module and the circuit all use this form, so one email maps to exactly one registry slot.
library DkimNames {
    /// @notice Longest domain or selector the public-input layout carries (21 elements of 3 bytes).
    uint256 internal constant MAX_BYTES = 63;

    error InvalidDkimName();

    /// @dev Bit c is set for each allowed byte c: `-` `.` `0`-`9` `_` `a`-`z`.
    uint256 internal constant ALLOWED =
        (((1 << 26) - 1) << 0x61) | (1 << 0x5f) | (((1 << 10) - 1) << 0x30) | (1 << 0x2e) | (1 << 0x2d);

    /// @notice Reverts unless `name` is in canonical form.
    function validate(bytes memory name) internal pure {
        uint256 n = name.length;
        if (n == 0 || n > MAX_BYTES) revert InvalidDkimName();
        bool ok = true;
        assembly ("memory-safe") {
            let p := add(name, 0x20)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                ok := and(ok, and(shr(byte(0, mload(add(p, i))), ALLOWED), 1))
            }
        }
        if (!ok) revert InvalidDkimName();
    }

    /// @notice Registry slot of a (domain, selector) pair. Validates both names.
    function slotId(bytes memory domain, bytes memory selector) internal pure returns (bytes32) {
        validate(domain);
        validate(selector);
        return keccak256(abi.encode(domain, selector));
    }
}
