#ifndef VINCENT_VINSNAPSHOT_H
#define VINCENT_VINSNAPSHOT_H

#include "pubkey.h"
#include "script/script.h"
#include "uint256.h"

#include <cstdint>
#include <vector>

namespace vinsnapshot {

static const int64_t REPORT_SECONDS = 600;

struct Entry {
    uint64_t accountId = 0;
    uint160 nodeId;
};

struct Snapshot {
    uint256 genesis;
    uint64_t sequence = 0;
    int64_t issued = 0;
    int64_t expires = 0;
    std::vector<Entry> eligible;
    std::vector<unsigned char> signature;
};

uint256 Digest(const Snapshot& snapshot);

bool Verify(const Snapshot& snapshot,
            const uint256& expectedGenesis,
            const CPubKey& trustedIssuer);

bool AuthorizesAt(const Snapshot& snapshot,
                  uint64_t accountId,
                  const uint160& nodeId,
                  int64_t slotTime);

// Authenticate the snapshot before checking participation.
bool VerifyAuthorization(const Snapshot& snapshot,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t accountId,
                         const uint160& nodeId,
                         int64_t slotTime);

// expectedSequence must come from authenticated consensus state.
bool VerifyAuthorizationAtSequence(
    const Snapshot& snapshot,
    const uint256& expectedGenesis,
    const CPubKey& trustedIssuer,
    uint64_t expectedSequence,
    uint64_t accountId,
    const uint160& nodeId,
    int64_t slotTime);

// Compact VINS1 snapshot reference for a block commitment.
CScript MakeCommitment(const Snapshot& snapshot);

bool ParseCommitment(const CScript& script,
                     uint64_t& sequence,
                     uint256& digest);

} // namespace vinsnapshot

#endif
