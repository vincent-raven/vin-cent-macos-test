#ifndef VINCENT_VINPRODUCERPROOF_H
#define VINCENT_VINPRODUCERPROOF_H

#include "uint256.h"
#include <cstdint>
#include <vector>

class CKey;

namespace vinproducer {

// VIN_PRODUCER_PROOF_V1
// Isolated cryptographic proof, not a consensus rule.
// The candidate commitment is supplied by the caller.
// This module does NOT derive that commitment from a block.
struct Proof {
    uint256 genesis;
    int64_t height = 0;
    uint256 parent;
    uint64_t account = 0;
    uint160 node;
    uint256 candidate;
    std::vector<unsigned char> signature;
};

uint256 Digest(const Proof& proof);

// Test/prototype signing; does not access the running wallet.
bool Sign(Proof& proof, const CKey& key);

// Verifies signature and expected context.
// Does not establish QPID authorization, winning status,
// block contents, coinbase validity or payouts.
bool Verify(const Proof& proof,
            const uint256& expectedGenesis,
            int64_t expectedHeight,
            const uint256& expectedParent,
            const uint256& expectedCandidate);

} // namespace vinproducer

#endif
