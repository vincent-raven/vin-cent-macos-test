#ifndef VIN_REPLAYED_HISTORICAL_BEACON_H
#define VIN_REPLAYED_HISTORICAL_BEACON_H

#include "vinhistoricalbeacon.h"
#include "vinblocksmithreplayvalidator.h"

namespace vinbeacon {

// Non-enforcing prototype. Reuses existing frozen/current replay rules.
// Caller trusts accepted ancestry, initial participation configuration,
// cutoff height, bootstrap credentials and authority policy.
// No supplied frozen root or committee key is accepted.
// On false, seed is cleared. Input replay state is not modified.
bool VerifyReplayedHistoricalBeaconAndDeriveSeed(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxParticipationReplayBlocks,
    int64_t trustedCutoffHeight,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const HistoricalAuthorityPolicy& authorityPolicy,
    const std::vector<unsigned char>& signature,
    uint256& seed);

}
#endif
