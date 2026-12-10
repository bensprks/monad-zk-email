#!/usr/bin/env python3
"""Extracts signature vectors from the pinned `ethereum/lean-sphincs` tests into a JSON fixture.

The vectors are the Python reference signer's (`evm/sphincs.py`), as `evm/gen.py` wrote them into
`evm/test/LeanSphincs.t.sol`. `--check` fails if the committed fixture differs from the pinned tests.

    python3 -I scripts/lean_sphincs_vectors.py           # write the fixture
    python3 -I scripts/lean_sphincs_vectors.py --check   # compare only
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "contracts/lib/lean-sphincs/evm/test/LeanSphincs.t.sol"
FIXTURE = ROOT / "contracts/test/fixtures/lean-sphincs-vectors.json"
NAMES = ["python_key0_0", "python_key0_1", "python_key1_2", "python_key1_3"]

WORD = r"(0x[0-9a-f]{64})"
CHECK = re.compile(
    r'check\("(\w+)", ' + r", ".join([WORD] * 4) + r',\s*hex"([0-9a-f]+)"\)'
)


def extract() -> str:
    found = {m.group(1): m.groups()[1:] for m in CHECK.finditer(SOURCE.read_text())}
    vectors = []
    for name in NAMES:
        P, root, m0, m1, sig = found[name]
        assert len(sig) == 2 * 5646, name
        vectors.append({"name": name, "P": P, "root": root, "m0": m0, "m1": m1, "sig": "0x" + sig})
    return json.dumps({"source": "ethereum/lean-sphincs evm/test/LeanSphincs.t.sol", "vectors": vectors}, indent=1) + "\n"


def main() -> int:
    text = extract()
    if "--check" in sys.argv[1:]:
        if FIXTURE.read_text() != text:
            print(f"{FIXTURE.relative_to(ROOT)} differs from the pinned lean-sphincs tests", file=sys.stderr)
            return 1
        return 0
    FIXTURE.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
