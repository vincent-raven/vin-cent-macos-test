#ifndef VIN_HISTORICAL_BEACON_H
#define VIN_HISTORICAL_BEACON_H

#include "vinhistoricalauthority.h"

namespace vinbeacon {

// Non-enforcing historical authority + beacon verification wrapper.
// Caller supplies accepted ancestry, trusted bootstrap/policy and frozen root.
// Selection height is derived from acceptedParent; no caller-selected key.
// This does not establish consensus acceptance, DKG or governance.
// On false, seed is cleared.
bool VerifyHistoricalBeaconAndDeriveSeed(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    const HistoricalAuthorityPolicy& policy,
    const uint256& frozenRoot,
    const std::vector<unsigned char>& signature,
    uint256& seed);

}
#endif
