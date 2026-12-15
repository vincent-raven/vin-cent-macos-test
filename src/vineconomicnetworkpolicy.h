#ifndef VIN_ECONOMIC_NETWORK_POLICY_H
#define VIN_ECONOMIC_NETWORK_POLICY_H

#include "vinnetworkpolicy.h"
#include "vineconomics.h"
#include <algorithm>
#include <limits>

namespace vinnetwork {

// Trusted network settings, not fields supplied by an update transaction.
// All heights and monetary values are integers.
struct EconomicPolicy {
    bool enabled = false;
    int64_t payoutActivationHeight = 0;
    int64_t amountActivationHeight = 0;
    int64_t burnActivationHeight = 0;
    int64_t minimumUpdateDelay = 0;
    int64_t maximumUpdateDelay = 0;
    std::vector<unsigned char> authorityPublicKey;
    vineconomics::Bounds bounds;
    std::vector<vineconomics::Stage> initialStages;
};

// Parameter validation only. The consumer must additionally validate the
// authority's elliptic-curve point and authenticate each signed update.
inline bool ValidEconomicParameters(
    const EconomicPolicy& e, const QualificationPolicy& q)
{
    if (!e.enabled) {
        return e.payoutActivationHeight == 0 &&
            e.amountActivationHeight == 0 &&
            e.burnActivationHeight == 0 &&
            e.minimumUpdateDelay == 0 && e.maximumUpdateDelay == 0 &&
            e.authorityPublicKey.empty() && e.initialStages.empty() &&
            e.bounds.maximumSubsidy == 0 &&
            e.bounds.maximumRecipients == 0 &&
            e.bounds.maximumStages == 0 &&
            std::all_of(e.bounds.minimumBurns.begin(),
                        e.bounds.minimumBurns.end(),
                        [](int64_t value) { return value == 0; }) &&
            std::all_of(e.bounds.maximumBurns.begin(),
                        e.bounds.maximumBurns.end(),
                        [](int64_t value) { return value == 0; });
    }

    const int64_t maximumHeight = std::numeric_limits<int>::max() - 1;
    if (!q.enabled || !ValidQualificationParameters(q) ||
        e.payoutActivationHeight < q.activationHeight ||
        e.payoutActivationHeight > maximumHeight ||
        e.amountActivationHeight < e.payoutActivationHeight ||
        e.amountActivationHeight > maximumHeight ||
        e.burnActivationHeight < e.amountActivationHeight ||
        e.burnActivationHeight > maximumHeight ||
        e.minimumUpdateDelay < 1 ||
        e.maximumUpdateDelay < e.minimumUpdateDelay ||
        e.maximumUpdateDelay > maximumHeight ||
        e.bounds.maximumRecipients < 1 ||
        e.bounds.maximumRecipients > 1024 ||
        e.bounds.maximumStages < 1 || e.bounds.maximumStages > 64)
        return false;

    const auto& key = e.authorityPublicKey;
    if (!((key.size() == 33 && (key[0] == 2 || key[0] == 3)) ||
          (key.size() == 65 && key[0] == 4)))
        return false;

    return vineconomics::Validate(e.initialStages, e.bounds);
}

} // namespace vinnetwork
#endif
