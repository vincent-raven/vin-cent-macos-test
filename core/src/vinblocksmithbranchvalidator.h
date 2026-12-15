#ifndef VIN_BLOCKSMITH_BRANCH_VALIDATOR_H
#define VIN_BLOCKSMITH_BRANCH_VALIDATOR_H

#include "vinparticipationstate.h"
#include "uint256.h"

class CBlock;
class CBlockIndex;

namespace vinblocksmith {

// VIN_BLOCKSMITH_BRANCH_AUTHORIZATION_V1
//
// Non-enforcing ancestry check around the existing VINB validator.
//
// TRUST BOUNDARY:
// acceptedParent must be independently consensus-accepted.
// frozen and current replay states must be independently
// reconstructed from the accepted historical blocks.
// trustedCutoffHeight and trustedSeed must come from authenticated
// consensus policy, not candidate-supplied values.
//
// This function verifies branch consistency, not the acceptance
// or completeness of externally supplied history.

bool VerifyBranchBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& frozen,
    const vinparticipation::ReplayState& current,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int64_t trustedCutoffHeight,
    int winnerCount);

} // namespace vinblocksmith

#endif
