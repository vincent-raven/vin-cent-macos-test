#include "vinparticipationwire.h"
#include "primitives/block.h"

namespace vinparticipation {
namespace {

// Inspect the first push's payload position even if its declared
// length is malformed. Do not search inside arbitrary payload bytes.
bool HasEvidencePrefix(const CScript& script)
{
    if (script.size() < 2 || script[0] != OP_RETURN)
        return false;

    const unsigned char opcode = script[1];
    size_t offset;
    if (opcode >= 1 && opcode <= 75)
        offset = 2;
    else if (opcode == OP_PUSHDATA1)
        offset = 3;
    else if (opcode == OP_PUSHDATA2)
        offset = 4;
    else if (opcode == OP_PUSHDATA4)
        offset = 6;
    else
        return false;

    return script.size() >= offset + 4 &&
           script[offset] == 'V' && script[offset + 1] == 'I' &&
           script[offset + 2] == 'N' && script[offset + 3] == 'E';
}

} // namespace

bool MakeEvidenceScript(const Evidence& evidence, CScript& script)
{
    script.clear();
    std::vector<unsigned char> proof;
    if (!EncodeEvidence(evidence, proof))
        return false;

    script = CScript() << OP_RETURN << proof;
    return script.size() == 213;
}

bool ParseEvidenceScript(const CScript& script, Evidence& evidence)
{
    evidence = Evidence();
    if (script.size() != 213 || script[0] != OP_RETURN)
        return false;

    auto pc = script.begin() + 1;
    std::vector<unsigned char> data;
    opcodetype opcode;
    if (!script.GetOp(pc, opcode, data) ||
        pc != script.end() || opcode > OP_PUSHDATA4)
        return false;

    Evidence decoded;
    if (!DecodeEvidence(data, decoded))
        return false;

    CScript canonical;
    if (!MakeEvidenceScript(decoded, canonical) || canonical != script)
        return false;

    evidence = decoded;
    return true;
}

bool ExtractBlockEvidence(const CBlock& block,
                          std::vector<Evidence>& evidence)
{
    evidence.clear();
    std::vector<Evidence> result;

    for (const auto& tx : block.vtx) {
        if (!tx)
            return false;

        for (const auto& out : tx->vout) {
            if (!HasEvidencePrefix(out.scriptPubKey))
                continue;

            Evidence decoded;
            if (!ParseEvidenceScript(out.scriptPubKey, decoded))
                return false;

            result.push_back(decoded);
        }
    }

    evidence.swap(result);
    return true;
}

} // namespace vinparticipation
