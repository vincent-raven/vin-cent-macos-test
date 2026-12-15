
#ifndef VIN_BEACON_HANDOFF_APPROVAL_H
#define VIN_BEACON_HANDOFF_APPROVAL_H

#include "vinbeaconhandoffproof.h"

#include <vector>

namespace vinbeacon {

// VIN_COMMITTEE_DUAL_HANDOFF_APPROVAL_V1
//
// Requires BOTH:
// 1. The trusted bootstrap issuer's signature.
// 2. A BLS signature under the trusted outgoing committee key.
//
// TRUST BOUNDARY:
// The caller must establish the outgoing committee key from
// accepted chain history and authenticated committee policy.
//
// A valid BLS signature alone does not prove independent
// threshold-share participation or decentralized governance.
//
// This module is non-enforcing and changes no consensus rules.

uint256 CommitteeHandoffMessage(
    const HandoffRecord& record);

bool VerifyDualApprovedHandoff(
    const HandoffRecord& record,
    const uint256& trustedGenesis,
    int64_t trustedActivationHeight,
    const std::vector<unsigned char>& trustedOutgoingKey,
    const CPubKey& trustedBootstrapIssuer,
    const std::vector<unsigned char>& committeeSignature);

} // namespace vinbeacon

#endif
