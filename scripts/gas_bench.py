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

leanSPHINCS: the account's signature check (`HashSigAccountHarness.validateSignature`, the exact code
`validateUserOp` runs) is measured on real signatures from ethereum/lean-sphincs's Python reference
signer (contracts/test/fixtures/lean-sphincs-vectors.json), with the verifier inherited by the account
and with a separately deployed `LeanSphincs`. The `handleOp` rows use an account whose verifier is the
test-only mock (the reference vectors do not sign user-operation hashes); their signatures carry a real
signature's bytes so calldata costs match. The DKIM email verifier is a mock too, so the `request`
figures exclude the STARK verifier. Projections are printed separately and labelled as such.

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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACTS = ROOT / "contracts"
# anvil's first default dev account (public test key, never holds real funds).
DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEV_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

GOV_DELAY = 3600
RECOVERY_DELAY = 86400
DOMAIN, SELECTOR = "example.com", "s2026"

# Projections (not measured here). See docs/gas.md for sources.
PROJECTED = {
    "request_total": "~9.8M charged gas: this module path plus the layout-v2 DKIM verifier, which "
    "monad-pq-zk measured at 9.5M (100-bit lb7 q22 qp24, 114 KB proof)",
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def anvil():
    port = free_port()
    proc = subprocess.Popen(
        ["anvil", "--silent", "--port", str(port), "--network", "monad", "--enable-tx-gas-limit", "--steps-tracing"],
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


USEROP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
REQUEST = "(address,bytes,bytes,bytes32,uint64,bytes32)"
ZERO32 = "0x" + "00" * 32
ZERO_ADDR = "0x" + "00" * 20


def bench() -> list[dict]:
    run(["forge", "build"])
    rng = random.Random(2026)
    vectors = json.loads((CONTRACTS / "test/fixtures/lean-sphincs-vectors.json").read_text())["vectors"]
    with anvil() as url:
        c = Chain(url)
        registry = c.deploy("deploy DkimKeyRegistry", "src/DkimKeyRegistry.sol:DkimKeyRegistry", DEV_ADDR, str(GOV_DELAY))
        dkim = c.deploy("deploy MockDkimVerifier (test only)", "test/mocks/MockDkimVerifier.sol:MockDkimVerifier")
        ep = c.deploy("deploy MockEntryPoint (test only)", "test/mocks/MockEntryPoint.sol:MockEntryPoint")
        module = c.deploy("deploy EmailRecoveryModule", "src/EmailRecoveryModule.sol:EmailRecoveryModule", dkim, registry)
        standalone = c.deploy("deploy LeanSphincs (standalone verifier)", "lib/lean-sphincs/evm/src/LeanSphincs.sol:LeanSphincs")
        c.deploy("deploy HashSigAccount implementation (verifier inherited)", "src/HashSigAccount.sol:HashSigAccount", ep, ZERO_ADDR)
        mock_sig = c.deploy(None, "test/mocks/MockLeanSphincsVerifier.sol:MockLeanSphincsVerifier")
        impl = c.deploy(None, "src/HashSigAccount.sol:HashSigAccount", ep, mock_sig)
        factory = c.deploy("deploy HashSigAccountFactory", "src/HashSigAccountFactory.sol:HashSigAccountFactory", impl)

        # The account's leanSPHINCS check on real signatures, verifier inherited (warm self-call) and
        # standalone (cold call to another contract). One fresh harness per signature: the first call to
        # each is the account's first use, as in a user operation.
        harness = "test/lib/HashSigAccountHarness.sol:HashSigAccountHarness"
        for mode, verifier in (("inherited", ZERO_ADDR), ("standalone", standalone)):
            for v in vectors[:2]:
                key = run(["cast", "keccak", "0x" + v["P"][2:38] + v["root"][2:38]])
                h = c.deploy(None, harness, ep, verifier, key)
                sig = "0x" + v["P"][2:38] + v["root"][2:38] + v["sig"][2:]
                c.send(f"account: leanSPHINCS check, real signature ({mode} verifier, {v['name']})",
                       h, "validateSignature(bytes32,bytes32,bytes)", v["m0"], v["m1"], sig, trace=True)
        c.send("LeanSphincs.verify alone (standalone, reference)", standalone,
               "verify(bytes32,bytes32,bytes32,bytes32,bytes)", vectors[0]["P"], vectors[0]["root"],
               vectors[0]["m0"], vectors[0]["m1"], vectors[0]["sig"], trace=True)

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

        # The mock key: P and root of the first reference vector, so signatures carry real bytes.
        P, root, filler = vectors[0]["P"], vectors[0]["root"], vectors[0]["sig"][2 + 64:]
        key1 = run(["cast", "keccak", "0x" + P[2:38] + root[2:38]])
        request("module: request (enrol; mock DKIM verifier)", key1)
        c.warp(RECOVERY_DELAY)
        c.send("module: execute (after timelock)", module, "execute(address)", account)

        run(["cast", "send", account, "--value", "1ether", "--private-key", DEV_KEY, "--rpc-url", url])

        def handle(label: str, call_data: str):
            op = f"({account},0,0x,{call_data},{ZERO32},0,{ZERO32},0x,0x)"
            h = c.call(ep, f"getUserOpHash({USEROP})(bytes32)", op)
            tag = c.call(mock_sig, "tag(bytes32,bytes32,bytes32,bytes32)(bytes32)", P, root, h, ZERO32)
            sig = "0x" + P[2:38] + root[2:38] + tag[2:] + filler
            op = f"({account},0,0x,{call_data},{ZERO32},0,{ZERO32},0x,{sig})"
            return c.send(label, ep, f"handleOp({USEROP})", op, trace=True)

        transfer = run(["cast", "calldata", "execute(address,uint256,bytes)", DEV_ADDR, "1", "0x"])
        first = handle("account: handleOp 1-wei transfer (mock leanSPHINCS verifier)", transfer)
        handle("account: handleOp 1-wei transfer again (mock leanSPHINCS verifier)", transfer)
        inherited = next(r for r in c.rows if r["op"].startswith("account: leanSPHINCS check, real signature (inherited"))
        # Projection: the same user operation with the real check in place of the mock's.
        execution = first["execution_gas"] - first["verifier_call_gas"] + inherited["verifier_call_gas"]
        standard = 21000 + standard_calldata(first) + execution
        PROJECTED["handleOp_real_signature"] = (
            f"~{max(first['floor_gas'], standard):,} charged gas: the measured mock-verifier handleOp with the "
            f"measured inherited-verifier call ({inherited['verifier_call_gas']:,}) in place of the mock's "
            f"({first['verifier_call_gas']:,}); execution ~{execution:,}, standard cost ~{standard:,}, "
            f"calldata floor {first['floor_gas']:,}"
        )

        # Recovery started and vetoed by the current key.
        request("module: request (recover; mock DKIM verifier)", "0x" + "22" * 32)
        veto = run(["cast", "calldata", "execute(address,uint256,bytes)", module, "0", run(["cast", "calldata", "veto()"])])
        handle("account: veto via handleOp (mock leanSPHINCS verifier)", veto)

        c.send("registry: revokeKey", registry, "revokeKey(bytes32)", k1)
        return c.rows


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
    print("\nProjected (not measured):")
    for k, v in PROJECTED.items():
        print(f"- {k}: {v}")


if __name__ == "__main__":
    sys.exit(main())
