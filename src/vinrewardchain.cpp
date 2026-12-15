#include "vinrewardchain.h"
#include "chain.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include <algorithm>
#include <limits>
#include <utility>

namespace vinrewardchain {
namespace {
bool Reserved(const CScript& script)
{
    if (script.size() < 2 || script[0] != OP_RETURN) return false;
    size_t offset = 2;
    if (script[1] == OP_PUSHDATA1) offset = 3;
    else if (script[1] == OP_PUSHDATA2) offset = 4;
    else if (script[1] == OP_PUSHDATA4) offset = 6;
    else if (script[1] > 75) return false;
    static const unsigned char marker[] = {'V','I','N','R'};
    return script.size() >= offset + 4 &&
        std::equal(marker, marker + 4, script.begin() + offset);
}
}

bool Append(Snapshot& state, int64_t height,
            const CBlock& block, const uint256& hash)
{
    if (height < 1 || state.height == std::numeric_limits<int64_t>::max() ||
        height != state.height + 1 || hash.IsNull() ||
        block.hashPrevBlock != state.tip || block.vtx.empty())
        return false;
    for (const auto& tx : block.vtx)
        if (!tx) return false;
    bool mutated = false;
    if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot ||
        mutated || block.GetHash() != hash)
        return false;
    std::vector<vinreward::Record> records;
    for (const auto& tx : block.vtx) {
        for (const auto& output : tx->vout) {
            if (!Reserved(output.scriptPubKey)) continue;
            vinreward::Record record;
            if (!vinreward::ParseScript(output.scriptPubKey, record))
                return false;
            records.push_back(std::move(record));
        }
    }
    Snapshot next = state;
    if (!next.addresses.Apply(records)) return false;
    next.height = height;
    next.tip = hash;
    state = std::move(next);
    return true;
}

Cache::Cache(const uint256& chainGenesis, const CPubKey& trustedIssuer)
    : genesis(chainGenesis), issuer(trustedIssuer) {}

bool Cache::Reconstruct(
    const CBlockIndex* parent, const vinparticipation::BlockReader& reader,
    size_t batch, Snapshot& output)
{
    if (!parent || !parent->phashBlock || parent->nHeight < 0 ||
        !reader || batch < 1 || batch > 4096 ||
        genesis.IsNull() || !issuer.IsFullyValid())
        return false;
    const CBlockIndex* root = parent->GetAncestor(0);
    if (!root || !root->phashBlock || root->pprev ||
        root->GetBlockHash() != genesis)
        return false;
    Snapshot working(genesis, issuer);
    for (const auto& item : snapshots) {
        const Snapshot& cached = item.second;
        if (cached.height <= working.height ||
            cached.height > parent->nHeight)
            continue;
        const CBlockIndex* ancestor =
            parent->GetAncestor(static_cast<int>(cached.height));
        if (ancestor && ancestor->phashBlock &&
            ancestor->GetBlockHash() == cached.tip)
            working = cached;
    }
    while (working.height < parent->nHeight) {
        const int64_t end = std::min(
            int64_t(parent->nHeight), working.height + int64_t(batch));
        while (working.height < end) {
            const int64_t height = working.height + 1;
            const CBlockIndex* index =
                parent->GetAncestor(static_cast<int>(height));
            if (!index || !index->phashBlock || !index->pprev ||
                !index->pprev->phashBlock ||
                index->pprev->nHeight != height - 1 ||
                index->pprev->GetBlockHash() != working.tip)
                return false;
            CBlock block;
            if (!reader(*index, block) ||
                !Append(working, height, block, index->GetBlockHash()))
                return false;
        }
    }
    if (working.tip != parent->GetBlockHash()) return false;
    auto nextSnapshots = snapshots;
    auto nextOrder = order;
    nextSnapshots.erase(working.tip);
    nextOrder.erase(std::remove(nextOrder.begin(), nextOrder.end(),
                                working.tip), nextOrder.end());
    nextSnapshots.emplace(working.tip, working);
    nextOrder.push_back(working.tip);
    while (nextOrder.size() > 8) {
        nextSnapshots.erase(nextOrder.front());
        nextOrder.pop_front();
    }
    output = working;
    snapshots.swap(nextSnapshots);
    order.swap(nextOrder);
    return true;
}
}
