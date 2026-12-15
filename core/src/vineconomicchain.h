#ifndef VIN_ECONOMIC_CHAIN_H
#define VIN_ECONOMIC_CHAIN_H
#include "vineconomicwire.h"
#include "vinparticipationbranch.h"
#include <deque>
#include <map>

namespace vineconomicchain {
struct Snapshot {
    int64_t height=0;
    uint256 tip;
    vineconomics::UpdateState policy;
    Snapshot(const uint256& genesis,const CPubKey& authority,
             const vineconomics::Bounds& bounds,
             const std::vector<vineconomics::Stage>& initial,
             int64_t minimumDelay,int64_t maximumDelay)
        : tip(genesis),policy(genesis,authority,bounds,initial,
                              minimumDelay,maximumDelay) {}
};
bool Append(Snapshot&,int64_t,const CBlock&,const uint256&);

class Cache {
public:
    Cache(const uint256&,const CPubKey&,
          const vineconomics::Bounds&,
          const std::vector<vineconomics::Stage>&,int64_t,int64_t);
    bool Reconstruct(const CBlockIndex*,
                     const vinparticipation::BlockReader&,
                     size_t,Snapshot&);
private:
    uint256 genesis;
    CPubKey issuer;
    vineconomics::Bounds bounds;
    std::vector<vineconomics::Stage> initial;
    int64_t minimumDelay,maximumDelay;
    std::map<uint256,Snapshot> snapshots;
    std::deque<uint256> order;
};
}
#endif
