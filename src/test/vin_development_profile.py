#!/usr/bin/env python3
"""Generate a private vindev constructor from trusted bootstrap metadata."""
from pathlib import Path
import argparse
import hashlib
import json
import re

GENESIS = "b14b1075e1bdfdfa868cb2501afaf5664bc4dad9ae2aa9e5fc4f26df3a91bd5e"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def once(text, old, new):
    require(text.count(old) == 1, "Unexpected source boundary: " + old[:70])
    return text.replace(old, new, 1)

def generate(source, fixture, metadata):
    require(metadata.get("network") == "vindev", "Expected vindev metadata")
    require(metadata.get("genesis") == GENESIS, "Development genesis differs")
    enabled = metadata.get("shared_profiles")
    require(type(enabled) in (int, bool) and enabled == 1,
            "Shared profiles must be enabled")
    authority = metadata.get("issuer")
    require(isinstance(authority, str) and
            re.fullmatch(r"0[23][0-9a-f]{64}", authority) is not None,
            "Invalid compressed public authority encoding")

    marker = "void ConfigureBootstrap(const CPubKey& authority)"
    require(fixture.count(marker) == 1, "Expected one tested profile definition")
    opening = fixture.index("{", fixture.index(marker))
    depth = 1
    closing = opening + 1
    while closing < len(fixture) and depth:
        if fixture[closing] == "{":
            depth += 1
        elif fixture[closing] == "}":
            depth -= 1
        closing += 1
    require(depth == 0, "Unclosed profile definition")
    body = fixture[opening+1:closing-1]
    for required in (
        "authority.IsFullyValid()",
        "vinnetwork::ValidQualificationParameters(",
        "vinnetwork::ValidEconomicParameters(",
        "vineconomics::RegtestStages(*this)",
    ):
        require(required in body, "Tested policy validation is missing")

    fields = {
        "qualification_activation": "vinQualificationPolicy.activationHeight",
        "payout_activation": "vinEconomicPolicy.payoutActivationHeight",
        "amount_activation": "vinEconomicPolicy.amountActivationHeight",
        "burn_activation": "vinEconomicPolicy.burnActivationHeight",
    }
    for field, member in fields.items():
        matches = re.findall(
            re.escape(member) + r"\s*=\s*(\d+)\s*;", body
        )
        require(len(matches) == 1, "Ambiguous activation field: " + field)
        require(type(metadata.get(field)) is int and
                metadata[field] == int(matches[0]),
                "Metadata activation differs: " + field)

    marker = "class CVinDevParams :"
    boundary = "static std::unique_ptr<CChainParams> globalChainParams"
    require(source.count(marker) == 1 and source.count(boundary) == 1,
            "Expected one development constructor and factory boundary")
    start = source.index(marker)
    end = source.index(boundary, start)
    constructor = source[start:end]
    constructor = once(
        constructor,
        "        CheckVinDevGenesis(genesis);\n",
        "        CheckVinDevGenesis(genesis);\n"
        "        // Generated private development profile; public authority only.\n"
        f'        const auto authorityBytes = ParseHex("{authority}");\n'
        "        const CPubKey authority(authorityBytes.begin(),\n"
        "                               authorityBytes.end());\n"
        + body + "\n"
    )
    constructor = once(
        constructor,
        "        // Shared authority and economic profiles remain disabled until the\n"
        "        // separate development bootstrap policy is explicitly prepared.\n",
        ""
    )
    return (
        '#include "chainparams.h"\n'
        '#include "pubkey.h"\n'
        '#include "vineconomicprofile.h"\n'
        + source[:start] + constructor + source[end:]
    )

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chainparams", required=True, type=Path)
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument(
        "--fixture", type=Path,
        default=Path(__file__).with_name(
            "vin_development_bootstrap_standalone.cpp"
        )
    )
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    inputs = {
        args.chainparams.resolve(),
        args.metadata.resolve(),
        args.fixture.resolve(),
    }
    require(args.output.resolve() not in inputs,
            "Output must not replace an input file")
    require(not args.output.exists(), "Output already exists")
    generated = generate(
        args.chainparams.read_text(),
        args.fixture.read_text(),
        json.loads(args.metadata.read_text())
    )
    with args.output.open("x") as output:
        output.write(generated)
    print(json.dumps({
        "output": str(args.output.resolve()),
        "sha256": hashlib.sha256(generated.encode()).hexdigest(),
        "private_development_profile": True,
        "curve_validation": "retained in generated C++ constructor",
    }, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        raise SystemExit("ERROR: " + str(error))
