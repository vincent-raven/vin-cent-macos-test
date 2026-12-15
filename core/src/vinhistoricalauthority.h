#ifndef VIN_HISTORICAL_AUTHORITY_H
#define VIN_HISTORICAL_AUTHORITY_H

#include "vinbeaconhistory.h"
#include "vinrecordhistory.h"
#include "vinrecordfragments.h"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace vinbeacon {

// Non-enforcing prototype. All policy values are independently trusted.
// Epochs are half-open. No post-handoff rotations are supported.
// maxReplayBlocks caps accepted-parent height and each replay operation.
// The caller supplies accepted ancestry and its historical block reader.
// On failure, selectedKey is cleared.
struct HistoricalAuthorityPolicy {
    int64_t activationHeight = 0;
    int64_t successorRetirementHeight = 0;
    int64_t firstFragmentHeight = 0;
    int64_t lastFragmentHeight = 0;
    size_t maxReplayBlocks = 0;
    vinfragments::RecordDigest expectedDigest{};
};

bool ResolveHistoricalHandoffAuthority(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    const HistoricalAuthorityPolicy& policy,
    std::vector<unsigned char>& selectedKey);

}
#endif
