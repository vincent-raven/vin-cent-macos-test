#include "vineconomicwire.h"
#include "vinreward.h"
#include "vinparticipationblock.h"
#include "vinparticipationwire.h"
#include "consensus/merkle.h"
#include "primitives/block.h"

#include <algorithm>
#include <limits>

namespace vinparticipation {

namespace {

// Prototype dispatch: canonical VINE records belong to evidence.
// Every other output retains the legacy VIN2 reservation rules.
bool ExtractRegistrationRecords(
    const CBlock& block, std::vector<vinpulse::Pulse>& registrations)
{
    registrations.clear();
    std::vector<vinpulse::Pulse> result;
    static const unsigned char marker[] = {'V', 'I', 'N', '2'};

    for (const auto& tx : block.vtx) {
        for (const auto& out : tx->vout) {
            const auto& script = out.scriptPubKey;
            if (script.empty() || script[0] != OP_RETURN)
                continue;

            Evidence evidence;
            if (ParseEvidenceScript(script, evidence))
                continue;
            vineconomics::Update economic;
            if (vineconomics::ParseUpdateScript(script, economic))
                continue;
            vinreward::Record reward;
            if (vinreward::ParseScript(script, reward))
                continue;

            if (std::search(script.begin(), script.end(),
                            marker, marker + sizeof(marker)) == script.end())
                continue;

            vinpulse::Pulse registration;
            if (!vinpulse::ParseRegistrationScript(script, registration))
                return false;
            result.push_back(registration);
        }
    }

    registrations.swap(result);
    return true;
}

} // namespace

bool AppendAcceptedBlock(
    ReplayState& state,
    int64_t height,
    const CBlock& block,
    const uint256& acceptedBlockHash)
{
    if (acceptedBlockHash.IsNull() || height < 1 ||
        state.Height() == std::numeric_limits<int64_t>::max() ||
        height != state.Height() + 1 ||
        block.hashPrevBlock != state.TipHash() ||
        block.vtx.empty())
        return false;

    // Reject null transaction references before either parser
    // or the Merkle calculation can dereference them.
    for (const auto& tx : block.vtx) {
        if (!tx)
            return false;
    }

    bool mutated = false;
    const uint256 merkleRoot = BlockMerkleRoot(block, &mutated);
    if (mutated || merkleRoot != block.hashMerkleRoot)
        return false;

    if (block.GetHash() != acceptedBlockHash)
        return false;

    std::vector<vinpulse::Pulse> registrations;
    std::vector<Evidence> evidence;

    if (!ExtractBlockEvidence(block, evidence) ||
        !ExtractRegistrationRecords(block, registrations))
        return false;

    return state.Append(height, acceptedBlockHash,
                        block.hashPrevBlock, registrations, evidence);
}

} // namespace vinparticipation
