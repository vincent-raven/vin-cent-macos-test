#ifndef VIN_PARTICIPATION_REPLAY_CACHE_H
#define VIN_PARTICIPATION_REPLAY_CACHE_H
#include "vinparticipationbranch.h"
#include <deque>
#include <map>

namespace vinparticipation {

// Construct with independently trusted genesis, issuer and window policy.
// Caller supplies immutable accepted indices and their historical reader.
// Caller serializes access. No state is loaded from a peer or checkpoint file.
class ParentReplayCache {
public:
    ParentReplayCache(const uint256& genesis, const CPubKey& issuer,
                      int64_t window, int64_t anchorAge,
                      size_t maxSnapshots = 8);
    // Batch limit is 1..4096, not an absolute chain-height limit.
    // Failure leaves output and cached snapshots unchanged.
    bool Reconstruct(const CBlockIndex* parent, const BlockReader& reader,
                     size_t maxBlocksPerBatch, ReplayState& output);
    void Clear();
private:
    ReplayState initial;
    size_t capacity;
    std::map<uint256, ReplayState> snapshots;
    std::deque<uint256> order;
};
}
#endif
