#include "vinparticipationreplaycache.h"
#include "vinparticipationblock.h"
#include "chain.h"
#include "primitives/block.h"
#include <algorithm>
#include <utility>
#include <vector>

namespace vinparticipation {
ParentReplayCache::ParentReplayCache(
    const uint256& genesis, const CPubKey& issuer,
    int64_t window, int64_t anchorAge, size_t maxSnapshots)
    : initial(genesis, issuer, window, anchorAge), capacity(maxSnapshots) {}

void ParentReplayCache::Clear()
{
    snapshots.clear();
    order.clear();
}

bool ParentReplayCache::Reconstruct(
    const CBlockIndex* parent, const BlockReader& reader,
    size_t maxBlocksPerBatch, ReplayState& output)
{
    if (!parent || !parent->phashBlock || parent->nHeight < 0 ||
        !reader || maxBlocksPerBatch < 1 || maxBlocksPerBatch > 4096 ||
        capacity < 1 || capacity > 64)
        return false;
    uint256 initialRoot;
    if (!initial.Commitment(initialRoot)) return false;
    const CBlockIndex* genesis = parent->GetAncestor(0);
    if (!genesis || !genesis->phashBlock || genesis->nHeight != 0 ||
        genesis->pprev || genesis->GetBlockHash() != initial.TipHash())
        return false;

    ReplayState working = initial;
    for (const auto& item : snapshots) {
        const ReplayState& saved = item.second;
        if (saved.Height() <= working.Height() ||
            saved.Height() > parent->nHeight)
            continue;
        const CBlockIndex* anchor =
            parent->GetAncestor(static_cast<int>(saved.Height()));
        if (anchor && anchor->phashBlock &&
            anchor->GetBlockHash() == saved.TipHash())
            working = saved;
    }

    while (working.Height() < parent->nHeight) {
        const int64_t remaining = int64_t(parent->nHeight) - working.Height();
        const int64_t count = std::min<int64_t>(
            remaining, static_cast<int64_t>(maxBlocksPerBatch));
        const int target = static_cast<int>(working.Height() + count);
        const CBlockIndex* cursor = parent->GetAncestor(target);
        std::vector<const CBlockIndex*> batch;
        while (cursor && cursor->nHeight > working.Height()) {
            if (!cursor->phashBlock || !cursor->pprev ||
                !cursor->pprev->phashBlock ||
                cursor->pprev->nHeight != cursor->nHeight - 1 ||
                batch.size() >= maxBlocksPerBatch)
                return false;
            batch.push_back(cursor);
            cursor = cursor->pprev;
        }
        if (!cursor || !cursor->phashBlock ||
            cursor->nHeight != working.Height() ||
            cursor->GetBlockHash() != working.TipHash())
            return false;
        for (auto it = batch.rbegin(); it != batch.rend(); ++it) {
            CBlock block;
            const CBlockIndex* index = *it;
            if (!reader(*index, block) ||
                !AppendAcceptedBlock(working, index->nHeight,
                                     block, index->GetBlockHash()) ||
                !working.CompactHistory())
                return false;
        }
    }
    if (working.Height() != parent->nHeight ||
        working.TipHash() != parent->GetBlockHash())
        return false;

    auto nextSnapshots = snapshots;
    auto nextOrder = order;
    const uint256 hash = working.TipHash();
    nextSnapshots.erase(hash);
    nextSnapshots.emplace(hash, working);
    nextOrder.erase(std::remove(nextOrder.begin(), nextOrder.end(), hash),
                    nextOrder.end());
    nextOrder.push_back(hash);
    while (nextOrder.size() > capacity) {
        nextSnapshots.erase(nextOrder.front());
        nextOrder.pop_front();
    }
    snapshots.swap(nextSnapshots);
    order.swap(nextOrder);
    output = std::move(working);
    return true;
}
}
