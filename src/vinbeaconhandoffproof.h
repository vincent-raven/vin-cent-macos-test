
#ifndef VIN_BEACON_HANDOFF_PROOF_H
#define VIN_BEACON_HANDOFF_PROOF_H

#include "uint256.h"
#include "key.h"

#include <cstdint>
#include <vector>

namespace vinbeacon {

// VIN_COMMITTEE_HANDOFF_PROOF_V1
//
// Bootstrap-authorized handoff evidence.
//
// The outgoing committee key must be authenticated by
// separate accepted-chain policy.
//
// The bootstrap issuer signs the exact transition.
// This does NOT prove decentralized committee approval.
//
// No consensus activation, DKG or governance implementation.

struct HandoffRecord {
    uint256 genesis;
    int64_t activationHeight = 0;
    uint64_t sequence = 0;
    std::vector<unsigned char> outgoingKey;
    std::vector<unsigned char> incomingKey;
    std::vector<unsigned char> signature;
};

uint256 HandoffDigest(const HandoffRecord& record);

bool SignHandoffRecord(
    HandoffRecord& record,
    const CKey& bootstrapIssuer);

bool VerifyHandoffRecord(
    const HandoffRecord& record,
    const uint256& trustedGenesis,
    int64_t trustedActivationHeight,
    const std::vector<unsigned char>& trustedOutgoingKey,
    const CPubKey& trustedBootstrapIssuer);

} // namespace vinbeacon

#endif
