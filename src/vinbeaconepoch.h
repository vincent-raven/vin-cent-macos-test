#ifndef VIN_BEACON_EPOCH_H
#define VIN_BEACON_EPOCH_H

#include "uint256.h"

#include <cstdint>
#include <vector>

class CBlockIndex;

namespace vinbeacon {

// VIN_BEACON_EPOCH_PROTOTYPE_V1
//
// This module checks an ALREADY AUTHENTICATED key schedule
// against a caller-trusted parent chain.
//
// Matching an ancestor hash DOES NOT authenticate the
// committee record allegedly found in that ancestor.
//
// The caller must establish:
// 1. Bootstrap trust anchor or valid rotation authority.
// 2. Authenticity of every committee record.
// 3. Correct committee membership and applicable policy.
// 4. Acceptance of the parent branch.
//
// Epoch intervals are [activationHeight, retirementHeight).
// A gap fails closed. An overlap fails closed.
// No implicit bootstrap fallback exists.

struct CommitteeEpoch {
    uint256 genesis;
    int64_t sourceHeight = 0;
    uint256 sourceHash;

    int64_t activationHeight = 0;
    int64_t retirementHeight = 0;

    // Compressed BLS public key, G1, 48 bytes.
    // Cryptographic validity is checked by vinbeaconverify.
    std::vector<unsigned char> publicKey;
};

bool ResolveAuthenticatedCommitteeKey(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const std::vector<CommitteeEpoch>& authenticatedEpochs,
    std::vector<unsigned char>& committeeKey);

} // namespace vinbeacon

#endif
