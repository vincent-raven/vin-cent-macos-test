#ifndef VINCENT_VINREWARDCHAIN_H
#define VINCENT_VINREWARDCHAIN_H
#include "vinreward.h"
#include "vinparticipationbranch.h"
#include <deque>
#include <map>

namespace vinrewardchain {
struct Snapshot {
    int64_t height = 0;
    uint256 tip;
    vinreward::State addresses;
    Snapshot(const uint256& genesis, const CPubKey& issuer)
        : tip(genesis), addresses(genesis, issuer) {}
};

// Candidate application is atomic and never publishes a cache snapshot.
bool Append(Snapshot&, int64_t, const CBlock&, const uint256&);

class Cache {
public:
    Cache(const uint256&, const CPubKey&);
    bool Reconstruct(const CBlockIndex*,
                     const vinparticipation::BlockReader&,
                     size_t batch, Snapshot&);
private:
    uint256 genesis;
    CPubKey issuer;
    std::map<uint256, Snapshot> snapshots;
    std::deque<uint256> order;
};
}
#endif
