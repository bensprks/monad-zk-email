// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";

/// @title IDkimEmailVerifier
/// @notice STARK verifier for the statement "this email, DKIM-signed under RSA-2048 key N, comes from
///         a committed address and carries a committed Subject command".
/// @dev Placeholder for the DKIM email example verifier in `monad-pq-zk`. `verify` is the generic
///      `IStarkVerifier.verify`; the public inputs follow `DkimPublicInputs` (see
///      `docs/public-inputs.md`). `publicInputLayout` lets an application refuse a verifier
///      built for a different layout at deployment time.
interface IDkimEmailVerifier is IStarkVerifier {
    /// @notice Identifier of the public-input layout this verifier reads
    ///         (`DkimPublicInputs.LAYOUT_ID` for layout v1).
    function publicInputLayout() external pure returns (bytes32);
}
