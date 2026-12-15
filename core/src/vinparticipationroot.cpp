#include "vinparticipationroot.h"

#include "primitives/block.h"

#include <vector>

namespace vinparticipation {
namespace {

// VIN_BLOCK_SET_ROOT_IMPLEMENTATION_V1
// Recognize a reserved marker at the beginning of any
// OP_RETURN data push, including truncated push payloads.
bool HasSetPrefix(const CScript& script)
{
    if (script.empty() || script[0] != OP_RETURN)
        return false;

    // VIN_VPSC_TRUNCATED_RECOGNITION_V2
    // Recognize reserved VPSC payloads even when their
    // enclosing data push is truncated.
    //
    // This is record recognition, not canonical parsing.
    // ParseSetCommitmentScript enforces canonical encoding.

    size_t pos = 1;

    while (pos < script.size()) {
        const unsigned char opcode = script[pos++];

        size_t declared = 0;
        size_t lengthBytes = 0;

        if (opcode <= 75) {
            declared = opcode;
        } else if (opcode == OP_PUSHDATA1) {
            lengthBytes = 1;
        } else if (opcode == OP_PUSHDATA2) {
            lengthBytes = 2;
        } else if (opcode == OP_PUSHDATA4) {
            lengthBytes = 4;
        } else {
            // Non-push opcode; inspect subsequent operations.
            continue;
        }

        if (lengthBytes != 0) {
            if (script.size() - pos < lengthBytes)
                return false;

            for (size_t i = 0; i < lengthBytes; ++i) {
                declared |=
                    size_t(script[pos + i]) << (8 * i);
            }

            pos += lengthBytes;
        }

        const size_t available = script.size() - pos;

        // Examine the available payload before checking
        // whether the declared push length is complete.
        if (available >= 4 &&
            script[pos] == 'V' &&
            script[pos + 1] == 'P' &&
            script[pos + 2] == 'S' &&
            script[pos + 3] == 'C')
            return true;

        if (declared > available)
            return false;

        pos += declared;
    }

    return false;
}

} // namespace

bool MakeSetCommitmentScript(
    const ReplayState& parent,
    CScript& script)
{
    script.clear();

    uint256 root;
    if (!parent.Commitment(root))
        return false;

    std::vector<unsigned char> data = {
        'V', 'P', 'S', 'C', 1
    };

    data.insert(data.end(), root.begin(), root.end());

    script = CScript() << OP_RETURN << data;

    return script.size() == 39;
}

bool ParseSetCommitmentScript(
    const CScript& script,
    uint256& root)
{
    root.SetNull();

    if (script.size() != 39 ||
        script[0] != OP_RETURN)
        return false;

    CScript::const_iterator pc = script.begin() + 1;

    opcodetype opcode;
    std::vector<unsigned char> data;

    if (!script.GetOp(pc, opcode, data) ||
        pc != script.end() ||
        opcode > OP_PUSHDATA4 ||
        data.size() != 37)
        return false;

    if (data[0] != 'V' ||
        data[1] != 'P' ||
        data[2] != 'S' ||
        data[3] != 'C' ||
        data[4] != 1)
        return false;

    // Require canonical push encoding, not merely equivalent data.
    if ((CScript() << OP_RETURN << data) != script)
        return false;

    uint256 parsed;
    for (size_t i = 0; i < 32; ++i)
        parsed.begin()[i] = data[5 + i];

    root = parsed;
    return true;
}

bool CheckBlockSetCommitment(
    const ReplayState& parent,
    const CBlock& block)
{
    if (block.hashPrevBlock != parent.TipHash() ||
        block.vtx.empty() ||
        !block.vtx[0] ||
        !block.vtx[0]->IsCoinBase())
        return false;

    uint256 expected;
    if (!parent.Commitment(expected))
        return false;

    bool found = false;

    for (size_t txIndex = 0;
         txIndex < block.vtx.size();
         ++txIndex) {

        const auto& tx = block.vtx[txIndex];

        if (!tx)
            return false;

        for (const auto& output : tx->vout) {
            if (!HasSetPrefix(output.scriptPubKey))
                continue;

            uint256 supplied;
            if (found ||
                txIndex != 0 ||
                output.nValue != 0 ||
                !ParseSetCommitmentScript(
                    output.scriptPubKey, supplied) ||
                supplied != expected)
                return false;

            found = true;
        }
    }

    return found;
}

} // namespace vinparticipation
