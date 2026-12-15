#ifndef VINCENT_VINPARTICIPATION_H
#define VINCENT_VINPARTICIPATION_H

#include "uint256.h"
#include <cstdint>
#include <vector>

class CKey;

namespace vinparticipation {

// Isolated prototype; not connected to block validation or payouts.
struct Evidence {
    uint256 genesis;
    uint64_t accountId = 0;
    uint160 nodeId;
    uint64_t authorizationSequence = 0;
    uint256 authorizationDigest;
    int64_t anchorHeight = 0;
    uint256 anchorHash;
    std::vector<unsigned char> signature;
};

// Fixed v1 domain and field order; signature excluded from digest.
uint256 Digest(const Evidence& evidence);

// Requires nodeId to match Hash160 of the key's P2PKH script.
// Does not access or modify the running wallet.
bool Sign(Evidence& evidence, const CKey& key);

// Checks field shape, chain identity and node signature only.
// QPID authorization, ancestry, inclusion and windows are separate.
bool VerifySignature(const Evidence& evidence,
                     const uint256& expectedGenesis);

} // namespace vinparticipation

#endif
