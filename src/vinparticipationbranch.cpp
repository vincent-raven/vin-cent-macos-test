#include "vinparticipationbranch.h"

#include "vinparticipationblock.h"
#include "chain.h"
#include "primitives/block.h"

#include <utility>
#include <vector>

namespace vinparticipation {

bool ReconstructParentBranch(
    const CBlockIndex* parent,
    const ReplayState& genesisState,
    const BlockReader& reader,
    size_t maxReplayBlocks,
    ReplayState& output)
{
    // VIN_PARENT_BRANCH_REPLAY_IMPLEMENTATION_V1
    if (!parent || !reader || maxReplayBlocks == 0 ||
        genesisState.Height() != 0)
        return false;

    // Do not silently accept invalid replay parameters.
    uint256 initialRoot;
    if (!genesisState.Commitment(initialRoot))
        return false;

    std::vector<const CBlockIndex*> ancestry;
    const CBlockIndex* cursor = parent;

    while (cursor) {
        if (cursor->nHeight < 0 || !cursor->phashBlock)
            return false;

        if (cursor->nHeight == 0) {
            if (cursor->pprev ||
                cursor->GetBlockHash() != genesisState.TipHash())
                return false;
            break;
        }

        if (!cursor->pprev ||
            !cursor->pprev->phashBlock ||
            cursor->pprev->nHeight != cursor->nHeight - 1 ||
            ancestry.size() >= maxReplayBlocks)
            return false;

        ancestry.push_back(cursor);
        cursor = cursor->pprev;
    }

    if (!cursor)
        return false;

    ReplayState reconstructed = genesisState;

    // Genesis was initialized by the caller; replay height 1 onward.
    for (auto it = ancestry.rbegin(); it != ancestry.rend(); ++it) {
        const CBlockIndex* index = *it;

        CBlock block;
        if (!reader(*index, block))
            return false;

        if (!AppendAcceptedBlock(
                reconstructed,
                index->nHeight,
                block,
                index->GetBlockHash()))
            return false;
    }

    // Recheck that the result corresponds to the requested parent.
    if (reconstructed.Height() != parent->nHeight ||
        reconstructed.TipHash() != parent->GetBlockHash())
        return false;

    output = std::move(reconstructed);
    return true;
}

} // namespace vinparticipation
