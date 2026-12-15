#ifndef VIN_BLOCKSMITH_HISTORY_VALIDATOR_H
#define VIN_BLOCKSMITH_HISTORY_VALIDATOR_H

#include "vinbeaconepoch.h"
#include "vinparticipationbranch.h"
#include "vinparticipationstate.h"
#include "key.h"

#include <cstddef>
#include <cstdint>
#include <vector>

class CBlock;
class CBlockIndex;

namespace vinblocksmith {

// VIN_BLOCKSMITH_HISTORY_BOUND_AUTHORIZATION_V1
//
// Non-enforcing experimental integration.
//
// Reconstructs the authorized committee schedule from
// signed VINK records in historical blocks.
//
// Resolves the committee key for the candidate's height.
// Verifies the BLS beacon and replay-backed VINB proof.
//
// TRUSTED INPUTS:
// - Consensus-accepted parent and authenticated block reader
// - Chain genesis and initial replay configuration
// - Trusted bootstrap committee epoch
// - Trusted bootstrap authorization issuer
// - Eligibility cutoff and winner-count policy
//
// No decentralized governance, DKG or full consensus
// validation is established by this module.
//
// A block producer cannot independently supply the
// committee public key to this entry point.

bool VerifyHistoryBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const vinbeacon::CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedBootstrapIssuer,
    const std::vector<unsigned char>& beaconSignature,
    int winnerCount);

} // namespace vinblocksmith

#endif
