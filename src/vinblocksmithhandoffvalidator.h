#ifndef VIN_BLOCKSMITH_HANDOFF_VALIDATOR_H
#define VIN_BLOCKSMITH_HANDOFF_VALIDATOR_H

#include "vinreplayedhistoricalbeacon.h"

class CBlock;

namespace vinblocksmith {

// Non-enforcing prototype.
// Reconstructs the frozen root, authenticates historical committee authority,
// verifies the beacon, and applies existing replay-backed VINB authorization.
//
// Trusted inputs remain accepted ancestry, initial participation configuration,
// cutoff, bootstrap credentials, authority policy and winner count.
// No caller-supplied seed, root or committee key is accepted.
// Does not validate full blocks, rewards, PoW or consensus acceptance.
bool VerifyHandoffBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const vinbeacon::CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinbeacon::HistoricalAuthorityPolicy& authorityPolicy,
    const std::vector<unsigned char>& beaconSignature,
    int winnerCount);

}
#endif
