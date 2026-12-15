#ifndef VIN_BLOCKSMITH_REPLAY_VALIDATOR_H
#define VIN_BLOCKSMITH_REPLAY_VALIDATOR_H

#include "vinparticipationbranch.h"
#include "vinparticipationstate.h"
#include "uint256.h"

class CBlock;
class CBlockIndex;

namespace vinblocksmith {

// VIN_BLOCKSMITH_REPLAY_VALIDATOR_V1
// Non-enforcing prototype.
//
// TRUST BOUNDARY:
// The caller must authenticate the parent, historical blocks,
// genesis state, cutoff, selection seed and winner count.
//
// No BLS key verification or consensus enforcement is performed.

bool ReconstructAuthorizationStates(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    vinparticipation::ReplayState& frozen,
    vinparticipation::ReplayState& current);

bool VerifyFromParentBranch(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int winnerCount);

} // namespace vinblocksmith

#endif
