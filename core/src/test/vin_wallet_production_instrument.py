"""Expose ProduceOneBlock only in a temporary lottery source copy.

Usage: python3 vin_wallet_production_instrument.py INPUT_CPP OUTPUT_CPP
Link the output with vin_wallet_production_standalone.cpp and wallet test
support. Run that executable in candidate mode with a private directory.
Never install the generated source as production lottery.cpp.
"""
from pathlib import Path
import re
import sys

WRAPPER = b"""
// Temporary test-only access; production implementation above is unchanged.
namespace lottery {
bool VinTestProduceOneBlock(const CChainParams& params)
{
    return ProduceOneBlock(params);
}
}
"""

def instrument(source):
    if b"VinTestProduceOneBlock" in source:
        raise ValueError("Source already contains the test wrapper")
    pattern = (
        rb"^[ \t]*static[ \t]+bool[ \t]+ProduceOneBlock[ \t]*"
        rb"\([^;{}]*\)[ \t\r\n]*\{"
    )
    if len(re.findall(pattern, source, re.M)) != 1:
        raise ValueError("Expected one static ProduceOneBlock definition")
    return source + WRAPPER

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Expected INPUT_CPP OUTPUT_CPP")
    source, output = map(Path, sys.argv[1:])
    if source.resolve() == output.resolve():
        raise SystemExit("Input and output must differ")
    if output.exists():
        raise SystemExit("Output already exists")
    output.write_bytes(instrument(source.read_bytes()))
