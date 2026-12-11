#!/usr/bin/env python3
"""Measure charged gas of the contracts on a disposable local Monad node (`anvil --network monad`).

Monad bills a transaction's gas limit, not its gas used. Each transaction here is sent with
`gas_limit = eth_estimateGas`, and the charged gas is read back from the sender's balance change.

A transaction carrying a leanSPHINCS signature (~5.7 KB of calldata) is charged the EIP-7623
calldata floor (21,000 + 10 per calldata token), which is more than its execution plus standard
calldata cost; the charged column then hides execution. For those rows the "execution gas" column
is read from an opcode trace (`debug_traceTransaction`, anvil `--steps-tracing`): the top-level
frame's gas, without intrinsic or calldata cost, and the cost of the `STATICCALL` to the verifier
as seen by the caller (including any cold account access).

leanSPHINCS: the account is OpenZeppelin's `Account` with its own one-slot signer; user operations
and ERC-1271 (ERC-7739) signatures carry real signatures made by `mze-sign` (crates/mze-sign, the
pinned Rust signer, built here with `cargo build --release`), checked by the implementation's
inherited `LeanSphincs`. Calls go through ERC-7821 `execute`. `LeanSphincsVerifier`, the ERC-7913
verifier for other accounts, is measured on its own.

DKIM: the generated 100-bit verifier (`DkimEmail100Verifier`) is measured on its own, on proofs that
`mze-prove` (crates/mze-air) makes here with the production profile, and inside the module: the
end-to-end rows replay `contracts/test/EndToEndDkim.t.sol` (committed production-profile proofs of two
DKIM-signed test emails, `contracts/test/fixtures/dkim-e2e/`, and the Rust signer's user operations).
Those emails name fixed addresses and chain 143, so the module, EntryPoint and account are placed
there with `anvil_setCode` (the account is the factory's ERC-1167 clone). The other module rows use a
mock DKIM verifier and exclude the STARK verifier. Projections are printed separately and labelled as
such.

Usage (from the repository root, Foundry 1.9+ on PATH):
  python3 scripts/gas_bench.py            # prints a Markdown table
  python3 scripts/gas_bench.py --json     # machine-readable
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACTS = ROOT / "contracts"
# anvil's first default dev account (public test key, never holds real funds).
DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEV_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

GOV_DELAY = 86400
RECOVERY_DELAY = 86400
DOMAIN, SELECTOR = "example.com", "s2026"
# A public test seed for the account's leanSPHINCS key.
SIGNER_SEED = "0x" + "5a" * 32
MZE_SIGN = ROOT / "target/release/mze-sign"
MZE_PROVE = ROOT / "target/release/mze-prove"
# The production DKIM profile, as committed in contracts/src/verifier/DkimEmail100Verifier.sol.
DKIM_PROFILE = ["--log-blowup", "7", "--queries", "22", "--max-log-arity", "3", "--log-final-poly", "3",
                "--query-pow", "24", "--ood-pow", "0", "--batch-pow", "0", "--commit-pow", "0",
                "--proofs", "2", "--seed", "42", "--contract-name", "DkimEmail100Verifier"]

# Projections (not measured here), printed apart from the measurements. None at present.
PROJECTED: dict[str, str] = {}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def anvil():
    port = free_port()
    proc = subprocess.Popen(
        ["anvil", "--silent", "--port", str(port), "--network", "monad", "--enable-tx-gas-limit", "--steps-tracing",
         "--chain-id", "143"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(proc.stderr.read().decode()[-2000:])
            with contextlib.suppress(Exception):
                run(["cast", "chain-id", "--rpc-url", url])
                break
            time.sleep(0.2)
        yield url
    finally:
        proc.terminate()
        proc.wait()


def run(cmd: list[str], cwd: Path = CONTRACTS) -> str:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])}...: {r.stderr.strip()[-1500:]}")
    return r.stdout.strip()


class Chain:
    def __init__(self, url: str):
        self.url = url
        self.rows: list[dict] = []

    def call(self, to: str, sig: str, *args: str) -> str:
        return run(["cast", "call", to, sig, *args, "--rpc-url", self.url])

    def balance(self) -> int:
        return int(run(["cast", "balance", DEV_ADDR, "--rpc-url", self.url]))

    def _charge(self, label: str, before: int, receipt: dict, value: int = 0, calldata: int | None = None) -> dict:
        price = int(receipt["effectiveGasPrice"], 16)
        charged = (before - self.balance() - value) // price
        row = {"op": label, "gas_used": int(receipt["gasUsed"], 16), "charged_gas": charged}
        if calldata is not None:
            row["calldata_bytes"] = calldata
        self.rows.append(row)
        return row

    def trace(self, row: dict, tx_hash: str) -> dict:
        """Adds execution gas and the most expensive STATICCALL's cost (the verifier) to `row`."""
        logs = json.loads(run(["cast", "rpc", "debug_traceTransaction", tx_hash,
                               '{"disableStack":true,"disableStorage":true}', "--rpc-url", self.url]))["structLogs"]
        last = logs[-1]
        row["execution_gas"] = logs[0]["gas"] - last["gas"] + last["gasCost"]
        best = 0
        for i, step in enumerate(logs):
            if step["op"] != "STATICCALL":
                continue
            j = i + 1
            while j < len(logs) and logs[j]["depth"] > step["depth"]:
                j += 1
            best = max(best, step["gas"] - logs[j]["gas"])
        if best:
            row["verifier_call_gas"] = best
        return row

    def send(self, label: str | None, to: str, sig: str, *args: str, value: int = 0, trace: bool = False) -> dict:
        common = ["--rpc-url", self.url, "--from", DEV_ADDR]
        data = run(["cast", "calldata", sig, *args])
        est = int(run(["cast", "estimate", to, sig, *args, "--value", str(value), *common]))
        before = self.balance()
        out = run(
            ["cast", "send", to, sig, *args, "--value", str(value), "--gas-limit", str(est),
             "--private-key", DEV_KEY, "--json", "--rpc-url", self.url]
        )
        receipt = json.loads(out)
        if receipt["status"] != "0x1":
            raise RuntimeError(f"{label or sig} reverted")
        if label:
            row = self._charge(label, before, receipt, value, (len(data) - 2) // 2)
            row["floor_gas"] = calldata_floor(data)
            row["standard_calldata_gas"] = standard_calldata_bytes(data)
            return self.trace(row, receipt["transactionHash"]) if trace else row
        return receipt

    def deploy(self, label: str | None, contract: str, *ctor: str) -> str:
        before = self.balance()
        args = ["forge", "create", contract, "--broadcast", "--json", "--rpc-url", self.url, "--private-key", DEV_KEY]
        if ctor:
            args += ["--constructor-args", *ctor]
        out = json.loads(run(args))
        receipt = json.loads(run(["cast", "receipt", out["transactionHash"], "--json", "--rpc-url", self.url]))
        if label:
            self._charge(label, before, receipt)
        return out["deployedTo"]

    def place(self, address: str, deployed: str):
        """Copies the runtime code at `deployed` to `address` (no storage)."""
        run(["cast", "rpc", "anvil_setCode", address, run(["cast", "code", deployed, "--rpc-url", self.url]),
             "--rpc-url", self.url])

    def warp(self, seconds: int):
        run(["cast", "rpc", "evm_increaseTime", str(seconds), "--rpc-url", self.url])
        run(["cast", "rpc", "evm_mine", "--rpc-url", self.url])

    def now(self) -> int:
        return int(run(["cast", "block", "latest", "--field", "timestamp", "--rpc-url", self.url]))


def calldata_floor(data: str) -> int:
    """EIP-7623: 21,000 + 10 per token, a zero byte one token and any other byte four."""
    b = bytes.fromhex(data[2:])
    zeros = b.count(0)
    return 21000 + 10 * (zeros + 4 * (len(b) - zeros))


def standard_calldata_bytes(data: str) -> int:
    b = bytes.fromhex(data[2:])
    zeros = b.count(0)
    return 4 * zeros + 16 * (len(b) - zeros)


def standard_calldata(row: dict) -> int:
    return row["standard_calldata_gas"]


def fake_modulus(rng: random.Random) -> str:
    n = rng.getrandbits(2048) | (1 << 2047) | 1
    return "0x" + n.to_bytes(256, "big").hex()


def rand32(rng: random.Random) -> str:
    return "0x" + rng.getrandbits(256).to_bytes(32, "big").hex()


def keccak(data: str) -> str:
    return run(["cast", "keccak", data])


def keccak_text(text: str) -> str:
    return keccak("0x" + text.encode().hex())


def word(x: int) -> str:
    return "0x" + x.to_bytes(32, "big").hex()


def abi_words(words: list[str]) -> str:
    return "0x" + "".join(w[2:] for w in words)


def typed_data_hash(separator: str, struct_hash: str) -> str:
    return keccak("0x1901" + separator[2:] + struct_hash[2:])


ERC7821_BATCH = "0x01" + "00" * 31


def execute_calls(calls: list[tuple[str, int, str]]) -> str:
    """ERC-7821 `execute(batch mode, abi.encode(Execution[]))`."""
    data = run(["cast", "abi-encode", "f((address,uint256,bytes)[])",
                "[" + ",".join(f"({t},{v},{d})" for t, v, d in calls) + "]"])
    return run(["cast", "calldata", "execute(bytes32,bytes)", ERC7821_BATCH, data])


USEROP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
REQUEST = "(address,bytes,bytes,bytes32,uint64,bytes32)"
ZERO32 = "0x" + "00" * 32
ZERO_ADDR = "0x" + "00" * 20


def bench() -> list[dict]:
    run(["forge", "build"])
    run(["cargo", "build", "--release", "--quiet", "-p", "mze-sign", "-p", "mze-air"], cwd=ROOT)
    proofs = tempfile.TemporaryDirectory()
    run([str(MZE_PROVE), *DKIM_PROFILE, "--out-dir", proofs.name, "--sol-out", f"{proofs.name}/verifier.sol"], cwd=ROOT)
    fixture = json.loads((Path(proofs.name) / "fixture.json").read_text())
    rng = random.Random(2026)
    vectors = json.loads((CONTRACTS / "test/fixtures/lean-sphincs-vectors.json").read_text())["vectors"]
    with anvil() as url:
        c = Chain(url)
        registry = c.deploy("deploy DkimKeyRegistry", "src/DkimKeyRegistry.sol:DkimKeyRegistry", DEV_ADDR, str(GOV_DELAY))
        dkim = c.deploy("deploy MockDkimVerifier (test only)", "test/mocks/MockDkimVerifier.sol:MockDkimVerifier")
        ep = c.deploy("deploy MockEntryPoint (test only)", "test/mocks/MockEntryPoint.sol:MockEntryPoint")
        module = c.deploy("deploy EmailRecoveryModule", "src/EmailRecoveryModule.sol:EmailRecoveryModule", dkim, registry)
        lean = c.deploy("deploy LeanSphincsVerifier (ERC-7913)", "src/LeanSphincsVerifier.sol:LeanSphincsVerifier")
        impl = c.deploy("deploy HashSigAccount implementation (verifier inherited)", "src/HashSigAccount.sol:HashSigAccount",
                        ep, ZERO_ADDR)
        factory = c.deploy("deploy HashSigAccountFactory", "src/HashSigAccountFactory.sol:HashSigAccountFactory", impl)

        # The verifier on its own: ERC-7913 `verify` on a Rust signature, and upstream's `verify` on a
        # Python-signed vector (reference).
        # `mze-sign sign` prints the account framing `0[20] || uint16(36) || P || root || sig`; the
        # verifier takes the key `P || root` and the bare signature.
        public_key = run([str(MZE_SIGN), "public-key", SIGNER_SEED], cwd=ROOT)
        key1 = run(["cast", "keccak", public_key])  # its built-in `signerKey`
        h = rand32(rng)
        framed = run([str(MZE_SIGN), "sign", SIGNER_SEED, h], cwd=ROOT)
        assert framed[2 + 44:2 + 116] == public_key[2:], "unexpected account signature framing"
        raw = "0x" + framed[2 + 116:]
        assert c.call(lean, "verify(bytes,bytes32,bytes)(bytes4)", public_key, h, raw) == \
            run(["cast", "sig", "verify(bytes,bytes32,bytes)"])
        c.send("LeanSphincsVerifier.verify (ERC-7913), real signature", lean, "verify(bytes,bytes32,bytes)",
               public_key, h, raw, trace=True)
        c.send("LeanSphincs.verify (upstream entry point, reference)", lean,
               "verify(bytes32,bytes32,bytes32,bytes32,bytes)", vectors[0]["P"], vectors[0]["root"],
               vectors[0]["m0"], vectors[0]["m1"], vectors[0]["sig"], trace=True)

        # The real DKIM verifier on production-profile proofs of the two end-to-end test emails.
        verifier = c.deploy("deploy DkimEmail100Verifier (100-bit DKIM verifier)",
                            "src/verifier/DkimEmail100Verifier.sol:DkimEmail100Verifier")
        for k, p in enumerate(fixture["proofs"]):
            proof = "0x" + (Path(proofs.name) / p["file"]).read_bytes().hex()
            c.send(f"DkimEmail100Verifier.verify (end-to-end test email {k})", verifier,
                   "verify(uint32[],bytes)", "[" + ",".join(map(str, p["public_inputs"])) + "]", proof)

        end_to_end(c, verifier)

        # Registry.
        m1, m2 = fake_modulus(rng), fake_modulus(rng)
        c.send("registry: proposeKey (stores a new 2048-bit modulus)", registry, "proposeKey(bytes,bytes,bytes)",
               "0x" + DOMAIN.encode().hex(), "0x" + SELECTOR.encode().hex(), m1)
        slot = run(["cast", "keccak", run(["cast", "abi-encode", "f(bytes,bytes)",
                                           "0x" + DOMAIN.encode().hex(), "0x" + SELECTOR.encode().hex()])])
        c.warp(GOV_DELAY)
        c.send("registry: activateKey (after timelock)", registry, "activateKey(bytes32)", slot)
        c.send("registry: storeKey (account-chosen modulus)", registry, "storeKey(bytes)", m2)
        k1 = run(["cast", "keccak", m1])
        c.send("registry: setPolicy (pin)", registry, "setPolicy(bytes32,uint8,bytes32)", slot, "1", k1)
        pointer = c.call(registry, "resolve(address,bytes32)(bytes32,address)", DEV_ADDR, slot).split()[1]

        # Account with no key yet (enrolment by email).
        commitment = rand32(rng)
        init = run(["cast", "calldata", "configure(bytes32,uint64)", commitment, str(RECOVERY_DELAY)])
        c.send("factory: createAccount (clone + initialize + configure)", factory,
               "createAccount(bytes32,address,bytes,bytes32)", ZERO32, module, init, ZERO32)
        account = c.call(factory, "getAddress(bytes32,address,bytes,bytes32)(address)", ZERO32, module, init, ZERO32)

        def request(label: str, new_key: str):
            nonce = c.call(module, "configOf(address)((bytes32,uint64,uint64))", account).strip("()").split(", ")[2]
            req = f"({account},0x{DOMAIN.encode().hex()},0x{SELECTOR.encode().hex()},{new_key},{c.now() + 7 * 86400},{rand32(rng)})"
            inputs = json.loads(c.call(module, f"publicInputs({REQUEST},bytes32,uint64,address)(uint32[])", req,
                                       commitment, nonce, pointer, "--json"))[0]
            proof = c.call(dkim, "proofFor(uint32[])(bytes)", "[" + ",".join(map(str, inputs)) + "]")
            c.send(label, module, f"request({REQUEST},bytes)", req, proof)

        request("module: request (enrol; mock DKIM verifier)", key1)
        c.warp(RECOVERY_DELAY)
        c.send("module: execute (after timelock)", module, "execute(address)", account)

        run(["cast", "send", account, "--value", "1ether", "--private-key", DEV_KEY, "--rpc-url", url])

        def handle(label: str, call_data: str):
            op = f"({account},0,0x,{call_data},{ZERO32},0,{ZERO32},0x,0x)"
            h = c.call(ep, f"getUserOpHash({USEROP})(bytes32)", op)
            sig = run([str(MZE_SIGN), "sign", SIGNER_SEED, h], cwd=ROOT)
            op = f"({account},0,0x,{call_data},{ZERO32},0,{ZERO32},0x,{sig})"
            return c.send(label, ep, f"handleOp({USEROP})", op, trace=True)

        transfer = execute_calls([(DEV_ADDR, 1, "0x")])
        first = handle("account: handleOp 1-wei transfer (real leanSPHINCS signature)", transfer)
        handle("account: handleOp 1-wei transfer again (real leanSPHINCS signature)", transfer)
        first["standard_gas"] = 21000 + standard_calldata(first) + first["execution_gas"]

        # ERC-1271 through ERC-7739, as a contract would ask (sent as a transaction to measure it).
        account_fields = [keccak_text("HashSigAccount"), keccak_text("1"), word(143), "0x" + "00" * 12 + account[2:]]
        separator = keccak(abi_words([keccak_text(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), *account_fields]))
        hash32 = rand32(rng)
        digest = typed_data_hash(separator, keccak(abi_words([keccak_text("PersonalSign(bytes prefixed)"), hash32])))
        sig = run([str(MZE_SIGN), "sign", SIGNER_SEED, digest], cwd=ROOT)
        assert c.call(account, "isValidSignature(bytes32,bytes)(bytes4)", hash32, sig) == "0x1626ba7e"
        c.send("account: isValidSignature, personal sign (ERC-7739; real leanSPHINCS signature)",
               account, "isValidSignature(bytes32,bytes)", hash32, sig, trace=True)
        app, contents = rand32(rng), rand32(rng)
        grant = "Grant(address grantee,bytes32 scope,uint64 expiry)"
        typehash = keccak_text("TypedDataSign(Grant contents,string name,string version,uint256 chainId,"
                               "address verifyingContract,bytes32 salt)" + grant)
        digest = typed_data_hash(app, keccak(abi_words([typehash, contents, *account_fields, ZERO32])))
        sig = (run([str(MZE_SIGN), "sign", SIGNER_SEED, digest], cwd=ROOT) + app[2:] + contents[2:]
               + grant.encode().hex() + len(grant).to_bytes(2, "big").hex())
        hash32 = typed_data_hash(app, contents)
        assert c.call(account, "isValidSignature(bytes32,bytes)(bytes4)", hash32, sig) == "0x1626ba7e"
        c.send("account: isValidSignature, EIP-712 struct (ERC-7739; real leanSPHINCS signature)",
               account, "isValidSignature(bytes32,bytes)", hash32, sig, trace=True)

        # Recovery started and vetoed by the current key.
        request("module: request (recover; mock DKIM verifier)", "0x" + "22" * 32)
        veto = execute_calls([(module, 0, run(["cast", "calldata", "veto()"]))])
        handle("account: veto via handleOp (real leanSPHINCS signature)", veto)

        c.send("registry: revokeKey", registry, "revokeKey(bytes32)", k1)
        return c.rows


def end_to_end(c: Chain, verifier: str):
    """`EndToEndDkim.t.sol`'s honest path: veto an email by user operation, recover by email."""
    fx = CONTRACTS / "test/fixtures"
    ops = json.loads((fx / "dkim-e2e-userops.json").read_text())
    proofs = json.loads((fx / "dkim-e2e/fixture.json").read_text())["proofs"]
    emails = [json.loads((fx / f"dkim-e2e-{n}.json").read_text()) for n in ("veto", "recover")]
    account, module, ep = ops["account"], ops["module"], ops["entryPoint"]

    registry = c.deploy(None, "src/DkimKeyRegistry.sol:DkimKeyRegistry", DEV_ADDR, str(GOV_DELAY))
    c.send(None, registry, "proposeKey(bytes,bytes,bytes)", "0x" + DOMAIN.encode().hex(),
           "0x" + SELECTOR.encode().hex(), emails[0]["modulus"])
    slot = run(["cast", "keccak", run(["cast", "abi-encode", "f(bytes,bytes)",
                                       "0x" + DOMAIN.encode().hex(), "0x" + SELECTOR.encode().hex()])])
    c.warp(GOV_DELAY)
    c.send(None, registry, "activateKey(bytes32)", slot)
    c.place(module, c.deploy(None, "src/EmailRecoveryModule.sol:EmailRecoveryModule", verifier, registry))
    c.place(ep, c.deploy(None, "test/mocks/MockEntryPoint.sol:MockEntryPoint"))
    impl = c.deploy(None, "src/HashSigAccount.sol:HashSigAccount", ep, ZERO_ADDR)
    run(["cast", "rpc", "anvil_setCode", account,
         "0x363d3d373d3d3d363d73" + impl[2:].lower() + "5af43d82803e903d91602b57fd5bf3", "--rpc-url", c.url])
    init = run(["cast", "calldata", "configure(bytes32,uint64)", emails[0]["commitment"], str(RECOVERY_DELAY)])
    c.send(None, account, "initialize(bytes32,address,bytes)", ops["deviceA"]["signerKey"], module, init)
    run(["cast", "send", account, "--value", "1ether", "--private-key", DEV_KEY, "--rpc-url", c.url])

    def request(label: str, k: int):
        e = emails[k]
        req = (f"({account},0x{DOMAIN.encode().hex()},0x{SELECTOR.encode().hex()},{e['newKey']},"
               f"{e['expiry']},{e['nullifier']})")
        proof = "0x" + (fx / "dkim-e2e" / proofs[k]["file"]).read_bytes().hex()
        c.send(label, module, f"request({REQUEST},bytes)", req, proof)

    def handle(label: str, i: int):
        op = ops["ops"][i]
        tup = f"({account},{op['nonce']},0x,{op['callData']},{ZERO32},0,{ZERO32},0x,{op['signature']})"
        assert c.call(ep, f"getUserOpHash({USEROP})(bytes32)", tup) == op["userOpHash"]
        c.send(label, ep, f"handleOp({USEROP})", tup, trace=True)

    request("end-to-end: module request with the real DkimEmail100Verifier (email 1)", 0)
    handle("end-to-end: veto via handleOp (real leanSPHINCS signature)", 0)
    request("end-to-end: module request with the real DkimEmail100Verifier (email 2)", 1)
    c.warp(RECOVERY_DELAY)
    c.send("end-to-end: module execute (after timelock)", module, "execute(address)", account)
    assert c.call(account, "signerKey()(bytes32)") == ops["deviceB"]["signerKey"]
    handle("end-to-end: handleOp 1-wei transfer by the recovered key", 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = bench()
    if a.json:
        print(json.dumps({"measured": rows, "projected": PROJECTED}, indent=2))
        return
    print("Measured on `anvil --network monad` (Foundry %s), gas limit = estimate:\n" % run(["forge", "--version"]).splitlines()[0].split()[2])
    print("| operation | calldata bytes | charged gas | calldata floor | execution gas | verifier call |")
    print("|---|---:|---:|---:|---:|---:|")
    fmt = lambda r, k: f"{r[k]:,}" if k in r else ""
    for r in rows:
        print(f"| {r['op']} | {fmt(r, 'calldata_bytes')} | {r['charged_gas']:,} | {fmt(r, 'floor_gas')} "
              f"| {fmt(r, 'execution_gas')} | {fmt(r, 'verifier_call_gas')} |")
    if PROJECTED:
        print("\nProjected (not measured):")
    for k, v in PROJECTED.items():
        print(f"- {k}: {v}")


if __name__ == "__main__":
    sys.exit(main())
