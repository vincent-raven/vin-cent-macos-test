
#include "vinbeaconhistory.h"

#include "vinbeaconrecord.h"
#include "chain.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include "script/script.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <vector>

namespace vinbeacon {

bool ReconstructSignedCommitteeHistory(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedBootstrapIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    size_t maxReplayBlocks,
    std::vector<CommitteeEpoch>& authenticatedEpochs)
{
    authenticatedEpochs.clear();

    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        trustedGenesis.IsNull() ||
        !trustedBootstrapIssuer.IsFullyValid() ||
        !acceptedReader ||
        acceptedParent->nHeight < 0 ||
        acceptedParent->nHeight ==
            std::numeric_limits<int>::max() ||
        static_cast<uint64_t>(acceptedParent->nHeight) >
            maxReplayBlocks)
        return false;

    const CBlockIndex* genesis =
        acceptedParent->GetAncestor(0);

    if (!genesis ||
        !genesis->phashBlock ||
        genesis->pprev ||
        genesis->GetBlockHash() != trustedGenesis)
        return false;

    // Bootstrap is an independently trusted policy input.
    // A producer cannot introduce it through a block record.
    if (trustedBootstrap.genesis != trustedGenesis ||
        trustedBootstrap.sourceHeight != 0 ||
        trustedBootstrap.sourceHash != trustedGenesis ||
        trustedBootstrap.activationHeight != 1 ||
        trustedBootstrap.retirementHeight <= 1 ||
        trustedBootstrap.publicKey.size() != 48)
        return false;

    std::vector<CommitteeEpoch> result = {
        trustedBootstrap
    };

    uint64_t expectedSequence = 1;
    const CBlockIndex* previous = genesis;

    for (int64_t height = 1;
         height <= acceptedParent->nHeight;
         ++height)
    {
        const CBlockIndex* index =
            acceptedParent->GetAncestor(
                static_cast<int>(height));

        if (!index || !index->phashBlock ||
            index->nHeight != height ||
            index->pprev != previous)
            return false;

        CBlock block;

        if (!acceptedReader(*index, block) ||
            block.vtx.empty() ||
            block.GetHash() != index->GetBlockHash() ||
            block.hashPrevBlock != previous->GetBlockHash() ||
            BlockMerkleRoot(block) != block.hashMerkleRoot)
            return false;

        for (const auto& transaction : block.vtx) {
            if (!transaction)
                return false;

            for (const auto& output : transaction->vout) {
                const CScript& script = output.scriptPubKey;

                if (script.empty() || script[0] != OP_RETURN)
                    continue;

                CScript::const_iterator cursor = script.begin();
                opcodetype opcode;
                std::vector<unsigned char> bytes;

                if (!script.GetOp(cursor, opcode) ||
                    opcode != OP_RETURN)
                    return false;

                if (!script.GetOp(cursor, opcode, bytes))
                    continue;

                // Recognize the VINK marker in the first data push.
                // Other application OP_RETURN records are ignored.
                const bool recognized =
                    opcode <= OP_PUSHDATA4 &&
                    bytes.size() >= 4 &&
                    bytes[0] == 'V' &&
                    bytes[1] == 'I' &&
                    bytes[2] == 'N' &&
                    bytes[3] == 'K';

                if (!recognized)
                    continue;

                CommitteeRecord record;

                if (!ParseCommitteeRecordScript(script, record) ||
                    !VerifyCommitteeRecord(
                        record, trustedGenesis,
                        trustedBootstrapIssuer) ||
                    record.sequence != expectedSequence ||
                    expectedSequence ==
                        std::numeric_limits<uint64_t>::max() ||
                    record.activationHeight <= height ||
                    record.activationHeight !=
                        result.back().retirementHeight)
                    return false;

                CommitteeEpoch epoch;
                epoch.genesis = record.genesis;
                epoch.sourceHeight = height;
                epoch.sourceHash = index->GetBlockHash();
                epoch.activationHeight =
                    record.activationHeight;
                epoch.retirementHeight =
                    record.retirementHeight;
                epoch.publicKey = record.publicKey;

                result.push_back(epoch);
                ++expectedSequence;
            }
        }

        previous = index;
    }

    std::vector<unsigned char> resolved;

    if (!ResolveAuthenticatedCommitteeKey(
            acceptedParent, trustedGenesis,
            result, resolved))
        return false;

    authenticatedEpochs.swap(result);
    return true;
}

} // namespace vinbeacon
