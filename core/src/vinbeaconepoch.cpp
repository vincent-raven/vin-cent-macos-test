#include "vinbeaconepoch.h"

#include "chain.h"

#include <cstdint>
#include <limits>
#include <vector>

namespace vinbeacon {

bool ResolveAuthenticatedCommitteeKey(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const std::vector<CommitteeEpoch>& authenticatedEpochs,
    std::vector<unsigned char>& committeeKey)
{
    committeeKey.clear();

    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        trustedGenesis.IsNull() ||
        acceptedParent->nHeight < 0 ||
        acceptedParent->nHeight ==
            std::numeric_limits<int>::max() ||
        authenticatedEpochs.empty())
        return false;

    const CBlockIndex* genesis =
        acceptedParent->GetAncestor(0);

    if (!genesis ||
        !genesis->phashBlock ||
        genesis->pprev != nullptr ||
        genesis->GetBlockHash() != trustedGenesis)
        return false;

    const int64_t selectionHeight =
        static_cast<int64_t>(acceptedParent->nHeight) + 1;

    const CommitteeEpoch* selected = nullptr;
    int64_t precedingRetirement = 0;

    for (const CommitteeEpoch& epoch : authenticatedEpochs) {
        if (epoch.genesis != trustedGenesis ||
            epoch.sourceHash.IsNull() ||
            epoch.publicKey.size() != 48 ||
            epoch.sourceHeight < 0 ||
            epoch.sourceHeight > acceptedParent->nHeight ||
            epoch.activationHeight < 1 ||
            epoch.retirementHeight <= epoch.activationHeight ||
            epoch.sourceHeight >= epoch.activationHeight ||
            epoch.activationHeight < precedingRetirement)
            return false;

        const CBlockIndex* source =
            acceptedParent->GetAncestor(
                static_cast<int>(epoch.sourceHeight));

        if (!source ||
            !source->phashBlock ||
            source->GetBlockHash() != epoch.sourceHash)
            return false;

        // Ordered, non-overlapping epochs.
        precedingRetirement = epoch.retirementHeight;

        if (selectionHeight >= epoch.activationHeight &&
            selectionHeight < epoch.retirementHeight) {
            if (selected)
                return false;

            selected = &epoch;
        }
    }

    if (!selected)
        return false;

    committeeKey = selected->publicKey;
    return true;
}

} // namespace vinbeacon
