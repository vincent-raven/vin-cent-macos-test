#include "vinblocksmithhandoffvalidator.h"
#include "chain.h"
#include "primitives/block.h"
#include <limits>

namespace vinblocksmith {

bool VerifyHandoffBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const vinbeacon::CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinbeacon::HistoricalAuthorityPolicy& authorityPolicy,
    const std::vector<unsigned char>& beaconSignature,
    int winnerCount)
{
    if (!acceptedParent || !acceptedParent->phashBlock ||
        acceptedParent->nHeight < 1 ||
        acceptedParent->nHeight == std::numeric_limits<int>::max() ||
        winnerCount < 1 ||
        candidate.nHeight !=
            static_cast<int64_t>(acceptedParent->nHeight) + 1 ||
        candidate.hashPrevBlock != acceptedParent->GetBlockHash())
        return false;

    uint256 seed;
    if (!vinbeacon::VerifyReplayedHistoricalBeaconAndDeriveSeed(
            acceptedParent, genesisState, acceptedReader,
            maxReplayBlocks, trustedCutoffHeight,
            trustedGenesis, trustedBootstrap, trustedIssuer,
            authorityPolicy, beaconSignature, seed))
        return false;

    return VerifyFromParentBranch(
        acceptedParent, genesisState, acceptedReader,
        maxReplayBlocks, trustedCutoffHeight,
        candidate, trustedGenesis, seed, winnerCount);
}

}
