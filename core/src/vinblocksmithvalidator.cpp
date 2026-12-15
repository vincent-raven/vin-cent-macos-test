#include "vinblocksmithvalidator.h"

#include "vinproducerproof.h"
#include "vinproducerwire.h"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace vinblocksmith {

bool VerifyCandidateAuthorization(
    const vinparticipation::ReplayState& frozen,
    const vinparticipation::ReplayState& current,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int winnerCount)
{
    if (trustedGenesis.IsNull() ||
        trustedSeed.IsNull() ||
        winnerCount < 1 ||
        frozen.Height() < 0 ||
        current.Height() < 0 ||
        frozen.Height() > current.Height() ||
        current.Height() >= INT64_MAX ||
        candidate.hashPrevBlock != current.TipHash() ||
        int64_t(candidate.nHeight) != current.Height() + 1)
        return false;

    vinproducer::Proof proof;
    uint256 unsignedCommitment;

    if (!vinproducer::ExtractProof(
            candidate, proof, unsignedCommitment))
        return false;

    std::vector<uint64_t> selected;

    if (!frozen.SelectBlocksmithAccounts(
            trustedSeed, winnerCount, selected))
        return false;

    if (std::find(
            selected.begin(), selected.end(),
            proof.account) == selected.end())
        return false;

    std::vector<vinparticipation::Entry> eligible;

    if (!current.Eligible(eligible))
        return false;

    const bool producingNodeQualified = std::any_of(
        eligible.begin(), eligible.end(),
        [&](const vinparticipation::Entry& entry) {
            return entry.accountId == proof.account &&
                   entry.nodeId == proof.node;
        });

    if (!producingNodeQualified)
        return false;

    return vinproducer::Verify(
        proof, trustedGenesis,
        current.Height() + 1,
        current.TipHash(),
        unsignedCommitment);
}

} // namespace vinblocksmith
