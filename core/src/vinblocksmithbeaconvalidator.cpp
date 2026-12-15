#include "vinblocksmithbeaconvalidator.h"

#include "vinbeaconverify.h"
#include "vinblocksmithbranchvalidator.h"
#include "vinblocksmithreplayvalidator.h"

#include "chain.h"
#include "primitives/block.h"

#include <cstdint>
#include <limits>

namespace vinblocksmith {

bool VerifyBeaconBoundAuthorization(
    const CBlockIndex* acceptedParent,
    const vinparticipation::ReplayState& genesisState,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    int64_t trustedCutoffHeight,
    const CBlock& candidate,
    const uint256& trustedGenesis,
    const std::vector<unsigned char>& trustedCommitteeKey,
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
        winnerCount < 1 ||
        trustedCommitteeKey.size() != 48 ||
        beaconSignature.size() != 96)
        return false;

    const int64_t selectionHeight =
        static_cast<int64_t>(acceptedParent->nHeight) + 1;

    if (candidate.nHeight != selectionHeight ||
        candidate.hashPrevBlock != acceptedParent->GetBlockHash())
        return false;

    vinparticipation::ReplayState frozen = genesisState;
    vinparticipation::ReplayState current = genesisState;

    if (!ReconstructAuthorizationStates(
            acceptedParent,
            genesisState,
            acceptedReader,
            maxReplayBlocks,
            trustedCutoffHeight,
            frozen,
            current))
        return false;

    uint256 frozenRoot;
    if (!frozen.Commitment(frozenRoot) ||
        frozenRoot.IsNull())
        return false;

    uint256 seed;

    if (!vinbeacon::VerifyAndDeriveSeed(
            trustedGenesis,
            frozenRoot,
            selectionHeight,
            trustedCommitteeKey,
            beaconSignature,
            seed))
        return false;

    return VerifyBranchBoundAuthorization(
        acceptedParent,
        frozen,
        current,
        candidate,
        trustedGenesis,
        seed,
        trustedCutoffHeight,
        winnerCount);
}

} // namespace vinblocksmith
