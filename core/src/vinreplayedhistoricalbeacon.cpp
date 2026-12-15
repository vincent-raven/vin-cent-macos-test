#include "vinreplayedhistoricalbeacon.h"

namespace vinbeacon {

bool VerifyReplayedHistoricalBeaconAndDeriveSeed(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxParticipationReplayBlocks,
    int64_t trustedCutoffHeight,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const HistoricalAuthorityPolicy& authorityPolicy,
    const std::vector<unsigned char>& signature,
    uint256& seed)
{
    seed.SetNull();

    if (!acceptedParent || trustedGenesis.IsNull() ||
        genesisState.Height() != 0 ||
        genesisState.TipHash() != trustedGenesis ||
        signature.size() != 96)
        return false;

    vinparticipation::ReplayState frozen = genesisState;
    vinparticipation::ReplayState current = genesisState;

    if (!vinblocksmith::ReconstructAuthorizationStates(
            acceptedParent, genesisState, acceptedReader,
            maxParticipationReplayBlocks, trustedCutoffHeight,
            frozen, current))
        return false;

    uint256 frozenRoot;
    if (!frozen.Commitment(frozenRoot))
        return false;

    uint256 verifiedSeed;
    if (!VerifyHistoricalBeaconAndDeriveSeed(
            acceptedParent, trustedGenesis, trustedBootstrap,
            trustedIssuer, acceptedReader, authorityPolicy,
            frozenRoot, signature, verifiedSeed))
        return false;

    seed = verifiedSeed;
    return true;
}

}
