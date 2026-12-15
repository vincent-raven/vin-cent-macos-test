#ifndef VIN_BLOCKSMITH_BEACON_VALIDATOR_H
#define VIN_BLOCKSMITH_BEACON_VALIDATOR_H

#include "vinparticipationbranch.h"
#include "vinparticipationstate.h"
#include "uint256.h"

#include <cstddef>
#include <cstdint>
#include <vector>

class CBlock;
class CBlockIndex;

namespace vinblocksmith {

// VIN_BLOCKSMITH_BEACON_BOUND_AUTHORIZATION_V1
//
// Non-enforcing prototype.
//
// The caller MUST independently authenticate:
// - acceptedParent and its historical block reader
// - genesis replay state and trustedGenesis
// - the frozen eligibility cutoff and draw policy
// - trustedCommitteeKey and its applicable epoch
// - winnerCount
//
// The candidate cannot choose the committee key.
//
// This module does not authenticate committee membership,
// establish DKG, validate full consensus, or activate rewards.

bool VerifyBeaconBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const std::vector<unsigned char>& trustedCommitteeKey,
    const std::vector<unsigned char>& beaconSignature,
    int winnerCount);

} // namespace vinblocksmith

#endif
