
// VIN_HISTORICAL_RECORD_RECONSTRUCTION_TEST_V1
// Synthetic historical blocks, non-enforcing.

#include "vinrecordhistory.h"
#include "vinrecordfragments.h"

#include "chain.h"
#include "crypto/sha256.h"
#include "consensus/merkle.h"
#include "primitives/block.h"

#include <algorithm>
#include <iostream>
#include <memory>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool ok, const char* label)
{
    ++checks;
    if (!ok) ++failures;

    std::cout << (ok ? "PASS: " : "FAIL: ")
              << label << '\n';
}

static std::vector<unsigned char> Data(size_t n)
{
    std::vector<unsigned char> out(n);

    for (size_t i = 0; i < n; ++i)
        out[i] = static_cast<unsigned char>(i & 255);

    return out;
}

static vinfragments::RecordDigest Hash(
    const std::vector<unsigned char>& data)
{
    vinfragments::RecordDigest digest{};

    CSHA256()
        .Write(data.data(), data.size())
        .Finalize(digest.data());

    return digest;
}

static CBlock MakeBlock(
    const uint256& parent,
    int height,
    const std::vector<CScript>& scripts)
{
    CBlock block;

    block.nVersion = 4;
    block.hashPrevBlock = parent;
    block.nTime = 1700000000 + height;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce64 = height;
    block.mix_hash = uint256S("55");

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig =
        CScript() << height << OP_0;
    coinbase.vout.emplace_back(
        5000000000, CScript() << OP_TRUE);

    block.vtx.push_back(
        MakeTransactionRef(std::move(coinbase)));

    for (const auto& script : scripts) {
        CMutableTransaction tx;
        tx.vout.emplace_back(0, script);
        block.vtx.push_back(
            MakeTransactionRef(std::move(tx)));
    }

    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

struct History {
    std::vector<CBlock> blocks;
    std::vector<uint256> hashes;
    std::vector<std::unique_ptr<CBlockIndex>> indexes;

    History(
        const uint256& genesis,
        const std::vector<std::vector<CScript>>& scripts)
    {
        const int tip = static_cast<int>(scripts.size()) - 1;

        blocks.resize(tip + 1);
        hashes.resize(tip + 1);
        hashes[0] = genesis;

        for (int h = 1; h <= tip; ++h) {
            blocks[h] = MakeBlock(
                hashes[h-1], h, scripts[h]);

            hashes[h] = blocks[h].GetHash();
        }

        for (int h = 0; h <= tip; ++h) {
            indexes.emplace_back(new CBlockIndex());

            auto* index = indexes.back().get();
            index->nHeight = h;
            index->phashBlock = &hashes[h];
            index->pprev =
                h ? indexes[h-1].get() : nullptr;
            index->BuildSkip();
        }
    }

    const CBlockIndex* Parent() const
    {
        return indexes.back().get();
    }

    vinparticipation::BlockReader Reader() const
    {
        return [this](
            const CBlockIndex& index,
            CBlock& output)
        {
            int h = index.nHeight;

            if (h < 1 ||
                static_cast<size_t>(h) >= blocks.size() ||
                index.GetBlockHash() != hashes[h])
                return false;

            output = blocks[h];
            return true;
        };
    }
};

int main()
{
    const uint256 genesis = uint256S("01");
    const auto original = Data(310);
    const auto digest = Hash(original);

    std::vector<CScript> fragments;

    check(vinfragments::MakeFragments(
              original, fragments) &&
          fragments.size() == 8,
          "eight canonical certificate fragments");

    std::vector<std::vector<CScript>> scripts(8);

    if (fragments.size() == 8) {
        scripts[2] = {
            fragments[0], fragments[1], fragments[2]
        };
        scripts[3] = {
            fragments[3], fragments[4], fragments[5]
        };
        scripts[4] = {
            fragments[6], fragments[7]
        };
    }

    History valid(genesis, scripts);
    std::vector<unsigned char> output;

    auto read = [&](
        const History& h,
        const vinparticipation::BlockReader& reader,
        int first, int last, size_t budget,
        const vinfragments::RecordDigest& id,
        const uint256& trustedGenesis)
    {
        return vinfragments::ReadHistoricalRecord(
            h.Parent(), trustedGenesis, reader,
            first, last, budget, id, output);
    };

    check(read(valid, valid.Reader(),
               2, 4, 3, digest, genesis) &&
          output == original,
          "record reconstructed from three historical blocks");

    check(!read(valid, valid.Reader(),
                2, 3, 2, digest, genesis),
          "incomplete record before deadline rejected");

    check(!read(valid, valid.Reader(),
                2, 4, 2, digest, genesis),
          "insufficient replay budget rejected");

    auto missing = scripts;
    missing[4].pop_back();

    History absent(genesis, missing);

    check(!read(absent, absent.Reader(),
                2, 4, 3, digest, genesis),
          "missing historical fragment rejected");

    auto duplicate = scripts;
    duplicate[4].push_back(fragments[0]);

    History repeated(genesis, duplicate);

    check(!read(repeated, repeated.Reader(),
                2, 4, 3, digest, genesis),
          "duplicate historical fragment rejected");

    auto damaged = scripts;
    damaged[2][0].back() ^= 1;

    History corrupted(genesis, damaged);

    check(!read(corrupted, corrupted.Reader(),
                2, 4, 3, digest, genesis),
          "altered historical fragment rejected");

    const auto unavailable =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (index.nHeight == 3)
                return false;

            return valid.Reader()(index, block);
        };

    check(!read(valid, unavailable,
                2, 4, 3, digest, genesis),
          "missing historical block rejected");

    const auto tampered =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (!valid.Reader()(index, block))
                return false;

            if (index.nHeight == 3)
                ++block.nTime;

            return true;
        };

    check(!read(valid, tampered,
                2, 4, 3, digest, genesis),
          "altered historical header rejected");

    check(!read(valid, valid.Reader(),
                2, 4, 3, digest, uint256S("999")),
          "wrong trusted genesis rejected");

    auto wrongDigest = digest;
    wrongDigest[0] ^= 1;

    check(!read(valid, valid.Reader(),
                2, 4, 3, wrongDigest, genesis),
          "wrong record digest rejected");

    auto malformed = scripts;
    malformed[2][0] << OP_TRUE;

    History malformedHistory(genesis, malformed);

    check(!read(malformedHistory, malformedHistory.Reader(),
                2, 4, 3, digest, genesis),
          "malformed recognized fragment rejected");

    auto reordered = scripts;
    std::reverse(
        reordered[3].begin(),
        reordered[3].end());

    History differentOrder(genesis, reordered);

    check(read(differentOrder, differentOrder.Reader(),
               2, 4, 3, digest, genesis) &&
          output == original,
          "fragment transaction order does not matter");

    output = original;

    check(!read(valid, valid.Reader(),
                2, 3, 2, digest, genesis) &&
          output.empty(),
          "failed replay clears output");

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return checks == 14 && failures == 0 ? 0 : 1;
}
