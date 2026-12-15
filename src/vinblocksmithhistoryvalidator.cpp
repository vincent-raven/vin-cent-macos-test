#include "vinblocksmithhistoryvalidator.h"

#include "vinbeaconhistory.h"
#include "vinbeaconepoch.h"
#include "vinblocksmithbeaconvalidator.h"

#include "chain.h"
#include "primitives/block.h"

#include <cstdint>
#include <limits>
#include <vector>

namespace vinblocksmith {

bool VerifyHistoryBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const vinbeacon::CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedBootstrapIssuer,
    const std::vector<unsigned char>& beaconSignature,
    int winnerCount)
{
    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        acceptedParent->nHeight < 1 ||
        acceptedParent->nHeight ==
            std::numeric_limits<int>::max() ||
        trustedGenesis.IsNull() ||
        genesisState.TipHash() != trustedGenesis ||
        !trustedBootstrapIssuer.IsFullyValid() ||
        winnerCount < 1 ||
        beaconSignature.size() != 96)
        return false;

    const int64_t selectionHeight =
        static_cast<int64_t>(acceptedParent->nHeight) + 1;

    if (candidate.nHeight != selectionHeight ||
        candidate.hashPrevBlock !=
            acceptedParent->GetBlockHash())
        return false;

    std::vector<vinbeacon::CommitteeEpoch> epochs;

    if (!vinbeacon::ReconstructSignedCommitteeHistory(
            acceptedParent,
            trustedGenesis,
            trustedBootstrap,
            trustedBootstrapIssuer,
            acceptedReader,
            maxReplayBlocks,
            epochs))
        return false;

    std::vector<unsigned char> committeeKey;

    if (!vinbeacon::ResolveAuthenticatedCommitteeKey(
            acceptedParent,
            trustedGenesis,
            epochs,
            committeeKey))
        return false;

    // Existing verifier independently reconstructs frozen
    // and current participation states, verifies the BLS
    // signature under the historical committee key, then
    // validates account selection and VINB authorization.
    return VerifyBeaconBoundAuthorization(
        acceptedParent,
        genesisState,
        acceptedReader,
        maxReplayBlocks,
        trustedCutoffHeight,
        candidate,
        trustedGenesis,
        committeeKey,
        beaconSignature,
        winnerCount);
}

} // namespace vinblocksmith
