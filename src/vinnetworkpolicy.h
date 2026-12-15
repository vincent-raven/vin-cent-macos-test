#ifndef VIN_NETWORK_POLICY_H
#define VIN_NETWORK_POLICY_H

#include <cstdint>
#include <limits>
#include <vector>

namespace vinnetwork {

// Shared consensus settings. Wallet spending, publication permission,
// production permission and replay batch sizes are local operating options
// and deliberately do not belong in this structure.
struct QualificationPolicy {
    bool enabled = false;
    int64_t activationHeight = 0;
    int64_t fixedCutoffHeight = 0;
    int64_t freezeDepth = 0;
    int64_t evidenceWindow = 0;
    int64_t maximumAnchorAge = 0;
    int64_t winnerCount = 0;

    // Public authority bytes only. Consumers must perform the existing
    // full CPubKey validation before using this authority.
    std::vector<unsigned char> issuerPublicKey;
};

// Checks parameter relationships only. This does not authenticate an issuer,
// validate an elliptic-curve point, or activate any consensus rule.
inline bool ValidQualificationParameters(const QualificationPolicy& p)
{
    if (!p.enabled) {
        return p.activationHeight == 0 && p.fixedCutoffHeight == 0 &&
            p.freezeDepth == 0 && p.evidenceWindow == 0 &&
            p.maximumAnchorAge == 0 && p.winnerCount == 0 &&
            p.issuerPublicKey.empty();
    }
    if (p.activationHeight < 2 ||
        p.activationHeight > std::numeric_limits<int>::max() - 1 ||
        p.evidenceWindow < 1 || p.evidenceWindow > 4096 ||
        p.maximumAnchorAge < 1 || p.maximumAnchorAge > 4096 ||
        p.winnerCount < 1 || p.winnerCount > 1024)
        return false;

    if (p.freezeDepth == 0)
        return p.fixedCutoffHeight >= 0 &&
            p.fixedCutoffHeight <= p.activationHeight - 2;

    return p.fixedCutoffHeight == 0 && p.freezeDepth >= 1 &&
        p.freezeDepth <= p.activationHeight - 1;
}

// Resolves a cutoff on the supplied parent height. Failure preserves output.
inline bool QualificationCutoff(const QualificationPolicy& p,
                                int64_t parentHeight,
                                int64_t& output)
{
    if (!p.enabled || !ValidQualificationParameters(p) ||
        parentHeight < 1 ||
        parentHeight > std::numeric_limits<int>::max())
        return false;

    const int64_t cutoff = p.freezeDepth > 0
        ? parentHeight - p.freezeDepth : p.fixedCutoffHeight;
    if (cutoff < 0 || cutoff >= parentHeight)
        return false;

    output = cutoff;
    return true;
}

} // namespace vinnetwork
#endif
