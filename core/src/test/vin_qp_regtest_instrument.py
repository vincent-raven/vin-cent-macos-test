"""Temporary observation/fault instrumentation for the regtest QP regression."""
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]

def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Instrumentation anchor not unique: " + old[:80])
    return text.replace(old, new, 1)

def instrument(kind, text):
    if kind == "validation":
        text = once(
            text, '#include "vinqpregtest.h"',
            '#include "vinqpregtest.h"\n'
            'extern void VinTestQpObservedReceiver(bool);')
        return once(text, """    if (pindex->nHeight > 0 &&
        !vinqpregtest::CheckCandidate(
            block, pindex->pprev, chainparams, state))
        return false;""", """    if (pindex->nHeight > 0) {
        const bool qpAccepted = vinqpregtest::CheckCandidate(
            block, pindex->pprev, chainparams, state);
        VinTestQpObservedReceiver(qpAccepted);
        if (!qpAccepted)
            return false;
    }""")
    if kind != "lottery":
        raise ValueError("Expected validation or lottery")
    text = once(
        text, '#include "vinqpregtest.h"',
        '#include "vinqpregtest.h"\n'
        'extern void VinTestQpObservedWalletPrepare();\n'
        'extern bool VinTestQpObservedWalletFinal(CBlock&);')
    prepare = """        if (!vinqpregtest::PrepareWallet(
                *pblock, pindexPrev, chainparams))
            return false;
"""
    finalize = """        if (!vinqpregtest::FinalizeWallet(
                *pblock, pindexPrev, chainparams))
            return false;
"""
    text = once(text, prepare,
                prepare + "        VinTestQpObservedWalletPrepare();\n")
    text = once(text, finalize, finalize +
                "        if (!VinTestQpObservedWalletFinal(*pblock))\n"
                "            return false;\n")
    existing = runpy.run_path(
        str(ROOT / "src/test/vin_wallet_production_instrument.py"))
    return existing["instrument"](text.encode()).decode()

if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Expected KIND INPUT_CPP OUTPUT_CPP")
    kind, input_name, output_name = sys.argv[1:]
    source, output = Path(input_name), Path(output_name)
    if source.resolve() == output.resolve() or output.exists():
        raise SystemExit("Output must be a new temporary file")
    output.write_text(instrument(kind, source.read_text()))
