#ifndef VIN_BLOCKSMITH_VALIDATOR_H
#define VIN_BLOCKSMITH_VALIDATOR_H

#include "vinparticipationstate.h"
#include "primitives/block.h"
#include "uint256.h"

namespace vinblocksmith {

// VIN_BLOCKSMITH_AUTHORIZATION_V1
//
// Non-enforcing authorization subcomponent.
//
// SECURITY BOUNDARY:
// The caller MUST independently authenticate:
//   - trustedGenesis
//   - trustedSeed (including BLS proof and committee key)
//   - frozen replay state and its accepted branch ancestry
//   - current parent replay state and its accepted ancestry
//   - winnerCount and applicable consensus policy
//
// This function does NOT authenticate those inputs.
// It does NOT perform full block or coinbase validation.
// No XHB1 consensus, reward, wallet or relay hooks.

bool VerifyCandidateAuthorization(
    const vinparticipation::ReplayState& frozen,
    const vinparticipation::ReplayState& current,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int winnerCount);

} // namespace vinblocksmith

#endif
