#include "vinblocksmithreplayvalidator.h"

#include "vinblocksmithbranchvalidator.h"
#include "chain.h"
#include "primitives/block.h"

#include <cstdint>
#include <limits>
#include <utility>

namespace vinblocksmith {

bool ReconstructAuthorizationStates(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    vinparticipation::ReplayState& frozen,
    vinparticipation::ReplayState& current)
{
    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        !acceptedReader ||
        maxReplayBlocks == 0 ||
        genesisState.Height() != 0 ||
        acceptedParent->nHeight < 1 ||
        acceptedParent->nHeight ==
            std::numeric_limits<int>::max() ||
        trustedCutoffHeight < 0 ||
        trustedCutoffHeight >= acceptedParent->nHeight)
        return false;

    const CBlockIndex* cutoff =
        acceptedParent->GetAncestor(
            static_cast<int>(trustedCutoffHeight));

    const CBlockIndex* genesis =
        acceptedParent->GetAncestor(0);

    if (!cutoff || !genesis ||
        !cutoff->phashBlock ||
        !genesis->phashBlock ||
        genesis->pprev != nullptr ||
        genesis->GetBlockHash() != genesisState.TipHash())
        return false;

    vinparticipation::ReplayState nextFrozen = genesisState;
    vinparticipation::ReplayState nextCurrent = genesisState;

    if (!vinparticipation::ReconstructParentBranch(
            cutoff, genesisState, acceptedReader,
            maxReplayBlocks, nextFrozen))
        return false;

    if (!vinparticipation::ReconstructParentBranch(
            acceptedParent, genesisState, acceptedReader,
            maxReplayBlocks, nextCurrent))
        return false;

    uint256 frozenRoot, currentRoot;

    if (!nextFrozen.Commitment(frozenRoot) ||
        !nextCurrent.Commitment(currentRoot) ||
        nextFrozen.Height() != trustedCutoffHeight ||
        nextFrozen.TipHash() != cutoff->GetBlockHash() ||
        nextCurrent.Height() != acceptedParent->nHeight ||
        nextCurrent.TipHash() != acceptedParent->GetBlockHash())
        return false;

    frozen = std::move(nextFrozen);
    current = std::move(nextCurrent);
    return true;
}

bool VerifyFromParentBranch(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int winnerCount)
{
    if (!acceptedParent ||
        trustedGenesis.IsNull() ||
        trustedSeed.IsNull() ||
        winnerCount < 1 ||
        genesisState.TipHash() != trustedGenesis)
        return false;

    vinparticipation::ReplayState frozen = genesisState;
    vinparticipation::ReplayState current = genesisState;

    if (!ReconstructAuthorizationStates(
            acceptedParent, genesisState, acceptedReader,
            maxReplayBlocks, trustedCutoffHeight,
            frozen, current))
        return false;

    return VerifyBranchBoundAuthorization(
        acceptedParent, frozen, current, candidate,
        trustedGenesis, trustedSeed,
        trustedCutoffHeight, winnerCount);
}

} // namespace vinblocksmith
