#ifndef VINCENT_VINPARTICIPATIONBRANCH_H
#define VINCENT_VINPARTICIPATIONBRANCH_H

#include "vinparticipationstate.h"

#include <cstddef>
#include <functional>

class CBlock;
class CBlockIndex;

namespace vinparticipation {

// VIN_PARENT_BRANCH_REPLAY_V1
//
// BlockReader supplies a historical block for the specified index.
// The caller is responsible for providing independently accepted
// historical block data from the requested chain branch.
using BlockReader =
    std::function<bool(const CBlockIndex&, CBlock&)>;

// Reconstruct the participation state of the specified parent.
//
// genesisState must be an untouched genesis-initialized ReplayState.
// maxReplayBlocks is an explicit resource limit, not a consensus rule.
//
// On failure, output is unchanged.
// This isolated adapter does not perform full block validation,
// access the heartbeat registry, or enforce VPSC consensus rules.
bool ReconstructParentBranch(
    const CBlockIndex* parent,
    const ReplayState& genesisState,
    const BlockReader& reader,
    size_t maxReplayBlocks,
    ReplayState& output);

} // namespace vinparticipation

#endif
