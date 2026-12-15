#include "vinhistoricalbeacon.h"
#include "vinbeaconverify.h"
#include "chain.h"

namespace vinbeacon {

bool VerifyHistoricalBeaconAndDeriveSeed(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    const HistoricalAuthorityPolicy& policy,
    const uint256& frozenRoot,
    const std::vector<unsigned char>& signature,
    uint256& seed)
{
    seed.SetNull();

    if (!acceptedParent || frozenRoot.IsNull() || signature.size() != 96)
        return false;

    std::vector<unsigned char> committeeKey;
    if (!ResolveHistoricalHandoffAuthority(
            acceptedParent, trustedGenesis, trustedBootstrap,
            trustedIssuer, acceptedReader, policy, committeeKey))
        return false;

    // Successful resolution has checked the parent height for overflow.
    const int64_t selectionHeight =
        static_cast<int64_t>(acceptedParent->nHeight) + 1;

    uint256 verifiedSeed;
    if (!VerifyAndDeriveSeed(
            trustedGenesis, frozenRoot, selectionHeight,
            committeeKey, signature, verifiedSeed))
        return false;

    seed = verifiedSeed;
    return true;
}

}
