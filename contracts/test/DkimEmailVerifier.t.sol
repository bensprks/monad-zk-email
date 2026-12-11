// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(unsafe-typecast)
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {EF5, KoalaBear5} from "monad-pq-zk/fields/KoalaBear5.sol";
import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";
import {DkimChallengeValues} from "../src/verifier/DkimChallengeValues.sol";
import {DkimEmail100Verifier} from "../src/verifier/DkimEmail100Verifier.sol";
import {DkimPublicInputs} from "../src/lib/DkimPublicInputs.sol";
import {DkimEmailTestVerifier} from "./verifier/DkimEmailTestVerifier.sol";

/// @dev Exposes the challenge-value hook: public inputs mutated inside a proof's statement change the
///      Fiat-Shamir transcript, so a full verification fails at proof of work before reaching it.
contract DkimHookProbe is DkimEmailTestVerifier {
    function challengeValues(uint256[] memory pv, EF5[] memory ch) external pure returns (EF5[] memory) {
        return _challengeValues(pv, ch);
    }
}

/// @title DkimEmailVerifierTest
/// @notice Differential and structured mutation tests for the DKIM email verifier: Plonky3 proofs
///         (`crates/mze-air`, `mze-prove`) of `mze-dkim`'s two test emails, public-input layout v2.
contract DkimEmailVerifierTest is Test {
    using stdJson for string;

    string private constant FIXTURE = "test/fixtures/dkim/";
    uint256 private constant P = KoalaBear5.P;
    uint256 private constant OFF_DOMAIN = 187;
    uint256 private constant OFF_SELECTOR = 209;
    uint256 private constant OFF_COMMITMENT = 231;
    uint256 private constant OFF_COMMAND = 247;
    uint256 private constant OFF_NULLIFIER = 263;
    uint256 private constant NUM_PUBLIC = 279;

    DkimEmailTestVerifier private verifier;

    function setUp() public {
        verifier = new DkimEmailTestVerifier();
    }

    function test_AcceptsPlonky3Proofs() public {
        (, uint32[] memory pis0, bytes memory proof0) = _loadAt(0);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(1);
        assertEq(pis0.length, NUM_PUBLIC);
        uint256 g = gasleft();
        verifier.verify(pis0, proof0);
        emit log_named_uint("DkimEmailTestVerifier gas (2 queries, not a production profile)", g - gasleft());
        verifier.verify(pis1, proof1);
        // Same key, domain and selector; different statements.
        for (uint256 i = 0; i < OFF_COMMITMENT; ++i) {
            assertEq(pis0[i], pis1[i]);
        }
        assertTrue(pis0[OFF_NULLIFIER] != pis1[OFF_NULLIFIER]);
    }

    function test_PublicInputsSpellTheStatement() public view {
        (, uint32[] memory pis,) = _loadAt(0);
        assertEq(_name(pis, OFF_DOMAIN), "example.com");
        assertEq(_name(pis, OFF_SELECTOR), "s2026");
        assertEq(verifier.publicInputLayout(), DkimPublicInputs.LAYOUT_ID);
    }

    /// @dev The proofs are of the statements `mze-dkim` wrote for the end-to-end tests.
    function test_ProofsAreOfTheEndToEndStatements() public view {
        string[2] memory files =
            ["test/fixtures/dkim-statement.json", "test/fixtures/dkim-statement-quoted.json"];
        for (uint256 k = 0; k < 2; ++k) {
            (, uint32[] memory pis,) = _loadAt(k);
            uint256[] memory want = vm.readFile(files[k]).readUintArray(".publicInputs");
            assertEq(want.length, pis.length);
            for (uint256 i = 0; i < want.length; ++i) {
                assertEq(pis[i], want[i]);
            }
        }
    }

    function test_RuntimeFitsMonadCodeLimit() public view {
        assertLt(address(verifier).code.length, 128 * 1024);
    }

    function test_Production100BitVerifierPinsConfigAndRejectsTestProof() public {
        DkimEmail100Verifier verifier100 = new DkimEmail100Verifier();
        assertEq(verifier100.logTraceHeight(), 14);
        assertEq(verifier100.traceWidth(), 197);
        assertEq(verifier100.numPublicValues(), NUM_PUBLIC);
        assertEq(verifier100.logBlowup(), 7);
        assertEq(verifier100.numQueries(), 22);
        assertEq(verifier100.oodPowBits(), 0);
        assertEq(verifier100.publicInputLayout(), DkimPublicInputs.LAYOUT_ID);
        assertLt(address(verifier100).code.length, 128 * 1024);
        assertTrue(verifier100.configHash() != verifier.configHash());
        emit log_named_bytes32("DkimEmail100Verifier configHash", verifier100.configHash());
        (, uint32[] memory pis, bytes memory testProof) = _loadAt(0);
        vm.expectRevert();
        verifier100.verify(pis, testProof);
    }

    function test_RejectsEveryPublicInputPlusOneAndWrongLengths() public {
        (, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert();
            verifier.verify(bad, proof);
        }
        uint32[] memory shorter = new uint32[](NUM_PUBLIC - 1);
        for (uint256 i = 0; i < NUM_PUBLIC - 1; ++i) {
            shorter[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(shorter, proof);
    }

    /// @dev Statement-level substitutions a relayer or a malicious prover would try.
    function test_RejectsStatementSubstitutions() public {
        (, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        // Another key: one modulus limb changed (still canonical).
        uint32[] memory bad = _copy(pis);
        bad[100] ^= 1;
        vm.expectRevert();
        verifier.verify(bad, proof);
        // Another domain of the same length (`example.com` -> `example.dom`).
        bad = _copy(pis);
        bad[OFF_DOMAIN + 3] += 1;
        vm.expectRevert();
        verifier.verify(bad, proof);
        // A longer domain (`example.com` -> `example.com.` with the extra byte in the padding).
        bad = _copy(pis);
        bad[OFF_DOMAIN] = 12;
        bad[OFF_DOMAIN + 4] = uint32(bad[OFF_DOMAIN + 4] | 0x2e);
        vm.expectRevert();
        verifier.verify(bad, proof);
        // Another selector, commitment, command and nullifier.
        uint256[4] memory pos = [OFF_SELECTOR + 1, OFF_COMMITMENT + 4, OFF_COMMAND + 15, OFF_NULLIFIER];
        for (uint256 k = 0; k < pos.length; ++k) {
            bad = _copy(pis);
            bad[pos[k]] = bad[pos[k]] == 0 ? 1 : bad[pos[k]] - 1;
            vm.expectRevert();
            verifier.verify(bad, proof);
        }
        // The other proof's statement.
        (, uint32[] memory pis1,) = _loadAt(1);
        vm.expectRevert();
        verifier.verify(pis1, proof);
    }

    /// @dev The hook is `pure`, so the compiler rejects storage, account and environment reads in
    ///      it. This checks the compiled code too: a call touches no storage and reaches no account.
    function test_ChallengeValuesReadOnlyTheirArguments() public {
        (, uint32[] memory pis,) = _loadAt(0);
        DkimHookProbe probe = new DkimHookProbe();
        EF5[] memory ch = new EF5[](2);
        ch[0] = EF5.wrap(0x1234567);
        ch[1] = EF5.wrap(0x89abcde);
        uint256[] memory pv = _wide(pis);
        vm.startStateDiffRecording();
        probe.challengeValues(pv, ch);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertGt(accesses.length, 0);
        for (uint256 i = 0; i < accesses.length; ++i) {
            assertEq(accesses[i].accessor, address(this));
            assertEq(accesses[i].account, address(probe));
            assertEq(accesses[i].storageAccesses.length, 0);
        }
    }

    function test_RejectsNonCanonicalPublicInputs() public {
        (, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        DkimHookProbe probe = new DkimHookProbe();
        EF5[] memory ch = new EF5[](2);
        ch[0] = EF5.wrap(0x1234567);
        ch[1] = EF5.wrap(0x89abcde);
        probe.challengeValues(_wide(pis), ch);
        // Modulus limb >= 2^11, top limb outside {2, 3}, even modulus.
        _expectHookRevert(probe, pis, ch, 5, pis[5] + 2048);
        _expectHookRevert(probe, pis, ch, 186, 1);
        _expectHookRevert(probe, pis, ch, 186, 4);
        _expectHookRevert(probe, pis, ch, 0, pis[0] ^ 1);
        // A commitment, command or nullifier limb >= 2^16 (the AIR pins digest words only mod 2^32).
        uint256[6] memory limbs = [
            OFF_COMMITMENT,
            OFF_COMMITMENT + 15,
            OFF_COMMAND + 3,
            OFF_NULLIFIER,
            OFF_NULLIFIER + 15,
            NUM_PUBLIC - 2
        ];
        for (uint256 k = 0; k < limbs.length; ++k) {
            _expectHookRevert(probe, pis, ch, limbs[k], pis[limbs[k]] + 0x10000);
        }
        // Name length 0 or 64, a byte beyond the length, an element >= 2^24.
        _expectHookRevert(probe, pis, ch, OFF_DOMAIN, 0);
        _expectHookRevert(probe, pis, ch, OFF_SELECTOR, 64);
        _expectHookRevert(probe, pis, ch, OFF_DOMAIN + 21, 1);
        _expectHookRevert(probe, pis, ch, OFF_SELECTOR + 1, pis[OFF_SELECTOR + 1] + (1 << 24));
        // A name byte outside `a-z 0-9 - . _`: upper case, punctuation, a UTF-8 lead byte.
        uint256[3] memory outside = [uint256(0x41), 0x21, 0xc3];
        uint256[2] memory names = [OFF_DOMAIN, OFF_SELECTOR];
        for (uint256 k = 0; k < outside.length; ++k) {
            for (uint256 j = 0; j < names.length; ++j) {
                uint256 e = names[j] + 1;
                _expectHookRevert(probe, pis, ch, e, (pis[e] & 0xffff) | (outside[k] << 16));
            }
        }
        // Wrong length.
        vm.expectRevert(DkimChallengeValues.NonCanonicalPublicInput.selector);
        probe.challengeValues(new uint256[](NUM_PUBLIC - 1), ch);
        // Any element >= P, through the verifier.
        uint32[] memory bad = _copy(pis);
        bad[OFF_COMMITMENT] = uint32(uint256(pis[OFF_COMMITMENT]) + P);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(bad, proof);
    }

    function test_RejectsMutationInEveryProofSection() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        string[17] memory names = [
            "trace_commitment",
            "aux_commitment",
            "quotient_commitment",
            "ood_pow",
            "opened_trace_local",
            "opened_trace_next",
            "opened_quotient",
            "opened_random",
            "opened_aux_local",
            "opened_aux_next",
            "pcs_random_openings",
            "pcs_batch_pow",
            "pcs_commit_phase",
            "pcs_final_poly",
            "pcs_query_pow",
            "pcs_input_openings",
            "pcs_fri_openings"
        ];
        for (uint256 i = 0; i < names.length; ++i) {
            uint256[2] memory sec = _section(json, names[i]);
            assertGt(sec[1], sec[0], names[i]);
            uint256[3] memory offs = [sec[0], (sec[0] + sec[1]) / 2, sec[1] - 1];
            for (uint256 j = 0; j < 3; ++j) {
                bytes memory bad = bytes.concat(proof);
                bad[offs[j]] = bytes1(uint8(bad[offs[j]]) ^ 1);
                vm.expectRevert();
                verifier.verify(pis, bad);
            }
        }
        assertEq(_section(json, "trace_commitment")[0], 0);
        assertEq(_section(json, "pcs_fri_openings")[1], proof.length);
    }

    function test_RejectsNonCanonicalTrailingTruncatedAndCrossProof() public {
        (string memory json, uint32[] memory pis0, bytes memory proof0) = _loadAt(0);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(1);
        uint256 off = _section(json, "opened_aux_local")[0];
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        verifier.verify(pis0, _addPLE(proof0, off));
        vm.expectRevert();
        verifier.verify(pis0, bytes.concat(proof0, hex"00"));
        bytes memory shortProof = new bytes(proof0.length - 1);
        for (uint256 i = 0; i < shortProof.length; ++i) {
            shortProof[i] = proof0[i];
        }
        vm.expectRevert();
        verifier.verify(pis0, shortProof);
        vm.expectRevert();
        verifier.verify(pis0, proof1);
        vm.expectRevert();
        verifier.verify(pis1, proof0);
    }

    function test_RejectsNonCanonical248BitLeafSaltInInputAndFriOpenings() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        // Input opening leaf layout for trace matrix (197 public + 5 random = 202 elems = 808 B, then 8 salt elems = 32 B).
        uint256 inOff = _section(json, "pcs_input_openings")[0];
        for (uint256 s = 0; s < 8; ++s) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            verifier.verify(pis, _addPLE(proof, inOff + 202 * 4 + s * 4));
        }
        // FRI round 0 opening entry layout (arity 8 -> 7 sibling EF5s = 140 B, then 8 salt elems = 32 B).
        uint256 friOff = _section(json, "pcs_fri_openings")[0];
        for (uint256 s = 0; s < 8; ++s) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            verifier.verify(pis, _addPLE(proof, friOff + 7 * 20 + s * 4));
        }
    }

    // ---------------------------------------------------------------- helpers

    function _expectHookRevert(
        DkimHookProbe probe,
        uint32[] memory pis,
        EF5[] memory ch,
        uint256 i,
        uint256 v
    ) private {
        uint256[] memory bad = _wide(pis);
        bad[i] = v;
        vm.expectRevert(DkimChallengeValues.NonCanonicalPublicInput.selector);
        probe.challengeValues(bad, ch);
    }

    function _wide(uint32[] memory a) private pure returns (uint256[] memory b) {
        b = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    function _name(uint32[] memory pis, uint256 off) private pure returns (string memory) {
        bytes memory out = new bytes(pis[off]);
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = bytes1(uint8(pis[off + 1 + i / 3] >> (16 - 8 * (i % 3))));
        }
        return string(out);
    }

    /// @dev Proof `i` of the fixture: raw `proofs[i].file` next to the metadata-only `fixture.json`.
    function _loadAt(uint256 i)
        private
        view
        returns (string memory json, uint32[] memory pis, bytes memory proof)
    {
        json = vm.readFile(string.concat(FIXTURE, "fixture.json"));
        string memory key = string.concat(".proofs[", vm.toString(i), "]");
        uint256[] memory raw = json.readUintArray(string.concat(key, ".public_inputs"));
        pis = new uint32[](raw.length);
        for (uint256 k = 0; k < raw.length; ++k) {
            pis[k] = uint32(raw[k]);
        }
        proof = vm.readFileBinary(string.concat(FIXTURE, json.readString(string.concat(key, ".file"))));
    }

    function _section(string memory json, string memory name) private pure returns (uint256[2] memory r) {
        uint256[] memory a = json.readUintArray(string.concat(".sections.", name));
        r = [a[0], a[1]];
    }

    function _copy(uint32[] memory a) private pure returns (uint32[] memory b) {
        b = new uint32[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    function _addPLE(bytes memory a, uint256 off) private pure returns (bytes memory b) {
        b = bytes.concat(a);
        uint256 x = uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8)
            | (uint256(uint8(b[off + 2])) << 16) | (uint256(uint8(b[off + 3])) << 24);
        x += P;
        assert(x < 1 << 32);
        b[off] = bytes1(uint8(x));
        b[off + 1] = bytes1(uint8(x >> 8));
        b[off + 2] = bytes1(uint8(x >> 16));
        b[off + 3] = bytes1(uint8(x >> 24));
    }
}
