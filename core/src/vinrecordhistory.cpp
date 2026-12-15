
#include "vinrecordhistory.h"

#include "vinrecordfragments.h"
#include "chain.h"
#include "crypto/sha256.h"
#include "consensus/merkle.h"
#include "primitives/block.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace vinfragments {

bool ReadHistoricalRecord(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const vinparticipation::BlockReader& acceptedReader,
    int64_t firstHeight,
    int64_t lastHeight,
    size_t maxReplayBlocks,
    const RecordDigest& expectedDigest,
    std::vector<unsigned char>& record)
{
    record.clear();

    if (!acceptedParent ||
        !acceptedParent->phashBlock ||
        !acceptedReader ||
        trustedGenesis.IsNull() ||
        firstHeight < 1 ||
        lastHeight < firstHeight ||
        lastHeight > acceptedParent->nHeight ||
        static_cast<uint64_t>(
            lastHeight - firstHeight + 1) >
                maxReplayBlocks)
        return false;

    const CBlockIndex* genesis =
        acceptedParent->GetAncestor(0);

    if (!genesis ||
        !genesis->phashBlock ||
        genesis->pprev ||
        genesis->GetBlockHash() != trustedGenesis)
        return false;

    std::vector<CScript> fragments;

    for (int64_t height = firstHeight;
         height <= lastHeight; ++height)
    {
        const CBlockIndex* index =
            acceptedParent->GetAncestor(
                static_cast<int>(height));

        const CBlockIndex* previous =
            acceptedParent->GetAncestor(
                static_cast<int>(height - 1));

        if (!index ||
            !previous ||
            !index->phashBlock ||
            !previous->phashBlock ||
            index->nHeight != height ||
            index->pprev != previous)
            return false;

        CBlock block;

        if (!acceptedReader(*index, block) ||
            block.vtx.empty() ||
            block.GetHash() != index->GetBlockHash() ||
            block.hashPrevBlock != previous->GetBlockHash() ||
            BlockMerkleRoot(block) !=
                block.hashMerkleRoot)
            return false;

        for (const auto& transaction : block.vtx) {
            if (!transaction)
                return false;

            for (const auto& output : transaction->vout) {
                const CScript& script = output.scriptPubKey;

                if (script.empty() ||
                    script[0] != OP_RETURN)
                    continue;

                CScript::const_iterator cursor =
                    script.begin();

                opcodetype opcode;
                std::vector<unsigned char> bytes;

                if (!script.GetOp(cursor, opcode) ||
                    opcode != OP_RETURN)
                    return false;

                if (!script.GetOp(cursor, opcode, bytes))
                    continue;

                const bool recognized =
                    opcode <= OP_PUSHDATA4 &&
                    bytes.size() >= 4 &&
                    bytes[0] == 'V' &&
                    bytes[1] == 'I' &&
                    bytes[2] == 'N' &&
                    bytes[3] == 'F';

                if (!recognized)
                    continue;

                // Reject malformed recognized VINF records,
                // even when another valid record is present.
                if (bytes.size() < 40 ||
                    bytes.size() > 80 ||
                    script.size() > 83 ||
                    script !=
                        (CScript() << OP_RETURN << bytes) ||
                    bytes[4] != 1)
                    return false;

                if (!std::equal(
                        expectedDigest.begin(),
                        expectedDigest.end(),
                        bytes.begin() + 5))
                    continue;

                fragments.push_back(script);

                if (fragments.size() > MAX_FRAGMENTS)
                    return false;
            }
        }
    }

    std::vector<unsigned char> assembled;

    if (!ReassembleFragments(fragments, assembled))
        return false;

    RecordDigest actual{};

    CSHA256()
        .Write(assembled.data(), assembled.size())
        .Finalize(actual.data());

    if (actual != expectedDigest)
        return false;

    record.swap(assembled);
    return true;
}

} // namespace vinfragments
