#include "vinbeaconepoch.h"
#include "chain.h"

#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool good, const char* label)
{
    ++checks;
    if (!good)
        ++failures;

    std::cout << (good ? "PASS: " : "FAIL: ")
              << label << '\n';
}

int main()
{
    using vinbeacon::CommitteeEpoch;
    using vinbeacon::ResolveAuthenticatedCommitteeKey;

    std::vector<uint256> hashes(10);
    std::vector<std::unique_ptr<CBlockIndex>> indexes;

    for (int h = 0; h < 10; ++h) {
        hashes[h] = uint256S(
            std::to_string(h + 1).c_str());

        indexes.emplace_back(new CBlockIndex());

        CBlockIndex* index = indexes.back().get();

        index->nHeight = h;
        index->phashBlock = &hashes[h];
        index->pprev =
            h ? indexes[h-1].get() : nullptr;

        index->BuildSkip();
    }

    const uint256 genesis = hashes[0];

    const std::vector<unsigned char> firstKey(48, 0x11);
    const std::vector<unsigned char> nextKey(48, 0x22);

    CommitteeEpoch bootstrap;
    bootstrap.genesis = genesis;
    bootstrap.sourceHeight = 0;
    bootstrap.sourceHash = genesis;
    bootstrap.activationHeight = 1;
    bootstrap.retirementHeight = 5;
    bootstrap.publicKey = firstKey;

    CommitteeEpoch rotation;
    rotation.genesis = genesis;
    rotation.sourceHeight = 4;
    rotation.sourceHash = hashes[4];
    rotation.activationHeight = 5;
    rotation.retirementHeight = 12;
    rotation.publicKey = nextKey;

    const std::vector<CommitteeEpoch> firstOnly = {
        bootstrap
    };

    const std::vector<CommitteeEpoch> both = {
        bootstrap, rotation
    };

    std::vector<unsigned char> resolved;

    auto resolve = [&](
        const CBlockIndex* parent,
        const uint256& chainGenesis,
        const std::vector<CommitteeEpoch>& epochs)
    {
        return ResolveAuthenticatedCommitteeKey(
            parent, chainGenesis, epochs, resolved);
    };

    check(resolve(indexes[3].get(), genesis, firstOnly) &&
          resolved == firstKey,
          "bootstrap key selected before rotation");

    check(resolve(indexes[7].get(), genesis, both) &&
          resolved == nextKey,
          "rotated key selected from accepted ancestry");

    check(resolved != firstKey,
          "bootstrap key not reused after rotation");

    auto reject = [&](
        const CBlockIndex* parent,
        const uint256& chainGenesis,
        const std::vector<CommitteeEpoch>& epochs,
        const char* label)
    {
        resolved = firstKey;

        const bool accepted =
            resolve(parent, chainGenesis, epochs);

        check(!accepted && resolved.empty(), label);
    };

    auto wrongSource = both;
    wrongSource[1].sourceHash = uint256S("999");

    reject(indexes[7].get(), genesis, wrongSource,
           "wrong source block hash rejected");

    auto wrongEpochGenesis = both;
    wrongEpochGenesis[1].genesis = uint256S("999");

    reject(indexes[7].get(), genesis, wrongEpochGenesis,
           "wrong epoch genesis rejected");

    auto overlapping = both;
    overlapping[1].activationHeight = 4;
    overlapping[1].sourceHeight = 3;
    overlapping[1].sourceHash = hashes[3];

    reject(indexes[7].get(), genesis, overlapping,
           "overlapping committee epochs rejected");

    auto duplicated = both;
    duplicated.push_back(rotation);

    reject(indexes[7].get(), genesis, duplicated,
           "duplicate committee epoch rejected");

    auto gap = both;
    gap[1].activationHeight = 9;

    reject(indexes[7].get(), genesis, gap,
           "missing active epoch fails closed");

    auto malformedKey = both;
    malformedKey[1].publicKey.pop_back();

    reject(indexes[7].get(), genesis, malformedKey,
           "incorrect public key length rejected");

    auto premature = both;
    premature[1].activationHeight = 4;

    reject(indexes[7].get(), genesis, premature,
           "activation before source acceptance rejected");

    auto futureSource = both;
    futureSource[1].sourceHeight = 10;

    reject(indexes[7].get(), genesis, futureSource,
           "unavailable source ancestry rejected");

    reject(indexes[7].get(), uint256S("999"), both,
           "incorrect trusted genesis rejected");

    reject(indexes[7].get(), genesis, {},
           "missing committee schedule rejected");

    reject(nullptr, genesis, both,
           "missing accepted parent rejected");

    auto unordered = both;
    std::swap(unordered[0], unordered[1]);

    reject(indexes[7].get(), genesis, unordered,
           "out-of-order committee epochs rejected");

    reject(indexes[9].get(), genesis, firstOnly,
           "expired committee cannot silently resume");

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return failures == 0 && checks == 16 ? 0 : 1;
}
