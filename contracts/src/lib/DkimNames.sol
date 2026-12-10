// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title DkimNames
/// @notice Canonical form of a DKIM signing domain (`d=`) and selector (`s=`).
/// @dev Both are DNS names and compare case-insensitively, so the canonical form is lowercase ASCII
///      letters, digits, `-`, `.` and `_`, 1 to `MAX_BYTES` bytes. The registry, the recovery
///      module and the circuit all use this form, so one email maps to exactly one registry slot.
library DkimNames {
    /// @notice Longest domain or selector the v1 public-input layout carries (21 elements of 3 bytes).
    uint256 internal constant MAX_BYTES = 63;

    error InvalidDkimName();

    /// @notice Reverts unless `name` is in canonical form.
    function validate(bytes memory name) internal pure {
        uint256 n = name.length;
        if (n == 0 || n > MAX_BYTES) revert InvalidDkimName();
        for (uint256 i = 0; i < n; ++i) {
            bytes1 c = name[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "-" || c == "." || c == "_";
            if (!ok) revert InvalidDkimName();
        }
    }

    /// @notice Registry slot of a (domain, selector) pair. Validates both names.
    function slotId(bytes memory domain, bytes memory selector) internal pure returns (bytes32) {
        validate(domain);
        validate(selector);
        return keccak256(abi.encode(domain, selector));
    }
}
