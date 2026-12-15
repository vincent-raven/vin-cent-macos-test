#include "vinblocksmithbranchvalidator.h"

#include "vinblocksmithvalidator.h"
#include "chain.h"
#include "primitives/block.h"

#include <cstdint>
#include <limits>

namespace vinblocksmith {

bool VerifyBranchBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& frozen,
    const vinparticipation::ReplayState& current,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int64_t trustedCutoffHeight,
    int winnerCount)
{
    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        trustedGenesis.IsNull() ||
        trustedSeed.IsNull() ||
        winnerCount < 1 ||
        acceptedParent->nHeight < 1 ||
        acceptedParent->nHeight ==
            std::numeric_limits<int>::max() ||
        trustedCutoffHeight < 0 ||
        trustedCutoffHeight >= acceptedParent->nHeight ||
        frozen.Height() != trustedCutoffHeight ||
        current.Height() != acceptedParent->nHeight ||
        current.TipHash() != acceptedParent->GetBlockHash() ||
        candidate.hashPrevBlock !=
            acceptedParent->GetBlockHash() ||
        int64_t(candidate.nHeight) !=
            int64_t(acceptedParent->nHeight) + 1)
        return false;

    const CBlockIndex* genesis =
        acceptedParent->GetAncestor(0);

    const CBlockIndex* cutoff =
        acceptedParent->GetAncestor(
            static_cast<int>(trustedCutoffHeight));

    if (!genesis || !cutoff ||
        !genesis->phashBlock ||
        !cutoff->phashBlock ||
        genesis->nHeight != 0 ||
        genesis->pprev != nullptr ||
        genesis->GetBlockHash() != trustedGenesis ||
        cutoff->GetBlockHash() != frozen.TipHash())
        return false;

    return VerifyCandidateAuthorization(
        frozen, current, candidate,
        trustedGenesis, trustedSeed, winnerCount);
}

} // namespace vinblocksmith
