"""Test-only adapter for temporary mining RPC source copies.

Usage: python3 vin_slot_timing_rpc_instrument.py INPUT_CPP OUTPUT_CPP
Link its output with vin_slot_timing_rpc_standalone.cpp.
Never replace a production RPC source with the instrumented output.
"""
from pathlib import Path
import re
import sys

def instrument(text):
    hidden = re.sub(
        r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'
        r"'(?:\\.|[^'\\])*'",
        lambda m: "".join("\n" if c == "\n" else " " for c in m.group()),
        text)
    match = re.search(r"^UniValue\s+getblocktemplate\s*\(", hidden, re.M)
    if match is None:
        raise ValueError("getblocktemplate definition missing")
    opening = hidden.find("{", match.end())
    if opening < 0:
        raise ValueError("RPC opening brace missing")
    depth, end = 1, opening + 1
    while end < len(hidden) and depth:
        depth += (hidden[end] == "{") - (hidden[end] == "}")
        end += 1
    if depth:
        raise ValueError("Unbalanced RPC definition")
    body = text[opening:end]
    if body.count("return result;") != 2:
        raise ValueError("Expected both RPC template-return paths")
    if not body.count("GetParams()"):
        raise ValueError("RPC parameter calls missing")
    body = body.replace("GetParams()", "VinSlotRpcTestParams()")
    body = body.replace(
        "return result;",
        "VinSlotRpcObserve(*pblock);\n            return result;")
    declarations = (
        '#include "chainparams.h"\n'
        '#include "primitives/block.h"\n'
        'extern const CChainParams& VinSlotRpcTestParams();\n'
        'extern void VinSlotRpcObserve(const CBlock&);\n'
    )
    return declarations + text[:opening] + body + text[end:]

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Expected INPUT_CPP OUTPUT_CPP")
    source, destination = map(Path, sys.argv[1:])
    if source.resolve() == destination.resolve():
        raise SystemExit("Input and output must differ")
    if destination.exists():
        raise SystemExit("Output already exists")
    destination.write_text(instrument(source.read_text()))
