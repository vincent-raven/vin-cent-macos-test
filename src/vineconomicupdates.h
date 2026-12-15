#ifndef VIN_ECONOMIC_UPDATES_H
#define VIN_ECONOMIC_UPDATES_H

#include "vineconomics.h"
#include "pubkey.h"
#include "uint256.h"

class CKey;

namespace vineconomics {

struct Update {
    uint256 genesis;
    uint64_t sequence = 0;
    int64_t effectiveHeight = 0;
    bool lock = false;
    std::vector<Stage> stages;
    std::vector<unsigned char> signature;
};

uint256 UpdateDigest(const Update& update);
bool SignUpdate(Update& update, const CKey& key);
bool VerifyUpdate(const Update& update, const uint256& genesis,
                  const CPubKey& authority, const Bounds& bounds);

class UpdateState {
public:
    UpdateState(const uint256& genesis, const CPubKey& authority,
                const Bounds& bounds, const std::vector<Stage>& initial,
                int64_t minimumDelay, int64_t maximumDelay);

    // Inclusion height must be supplied by accepted-chain replay.
    // One outstanding schedule at a time. Failure leaves state unchanged.
    bool Apply(const Update& update, int64_t inclusionHeight);

    bool At(int64_t height, uint64_t qualifiedAccounts, Values& output) const;
    uint64_t Sequence() const;
    bool UpdatesClosed() const;
    bool LockedAt(int64_t height) const;

private:
    uint256 genesis_;
    CPubKey authority_;
    Bounds bounds_;
    std::vector<Stage> initial_;
    int64_t minimumDelay_;
    int64_t maximumDelay_;
    int64_t lastInclusion_ = 0;
    bool valid_ = false;
    std::vector<Update> history_;
};

} // namespace vineconomics
#endif
