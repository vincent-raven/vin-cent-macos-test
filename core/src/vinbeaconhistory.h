
#ifndef VIN_BEACON_HISTORY_H
#define VIN_BEACON_HISTORY_H

#include "vinbeaconepoch.h"
#include "vinparticipationbranch.h"
#include "key.h"

#include <cstddef>
#include <vector>

namespace vinbeacon {

// VIN_SIGNED_COMMITTEE_HISTORY_V1
//
// Replays committee authorization records from historical
// blocks on a caller-trusted accepted parent branch.
//
// A separately trusted bootstrap epoch and authorization
// issuer are required.
//
// This prototype requires consecutive, non-overlapping
// committee epochs and issuer-signed rotations.
//
// This is NOT decentralized committee governance.
// Neither full block consensus acceptance nor the issuer's
// trustworthiness is established by this module.
//
// On failure, the output is cleared.

bool ReconstructSignedCommitteeHistory(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedBootstrapIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    std::vector<CommitteeEpoch>& authenticatedEpochs);

} // namespace vinbeacon

#endif
