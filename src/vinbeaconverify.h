#ifndef VIN_BEACON_VERIFY_H
#define VIN_BEACON_VERIFY_H

#include "uint256.h"
#include <cstdint>
#include <vector>

namespace vinbeacon {

// VIN_BLS_BEACON_VERIFICATION_V1
// Isolated, non-enforcing cryptographic verifier.
//
// TRUST BOUNDARY:
// The caller must independently authenticate the committee key,
// genesis, frozen participation root, selection height and epoch.
// A block producer cannot supply its own trusted committee key.
//
// This module does not establish committee membership,
// threshold-key generation, blockchain acceptance or consensus.
//
// On failure, seed is always cleared.

bool VerifyAndDeriveSeed(
    const uint256& genesis,
    const uint256& frozenRoot,
    int64_t selectionHeight,
    const std::vector<unsigned char>& trustedCommitteeKey,
    const std::vector<unsigned char>& signature,
    uint256& seed);

} // namespace vinbeacon
#endif
