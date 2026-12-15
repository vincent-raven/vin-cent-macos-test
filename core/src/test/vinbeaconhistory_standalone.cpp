
// VIN_SIGNED_COMMITTEE_HISTORY_TEST_V1
// Synthetic blocks. Bootstrap issuer is independently trusted.
// No active consensus, DKG or decentralized key governance.

#include "vinbeaconhistory.h"
#include "vinbeaconrecord.h"

#include "chain.h"
#include "consensus/merkle.h"
#include "key.h"
#include "random.h"
#include "primitives/block.h"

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

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> bytes(32, 0);
    bytes.back() = n;

    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);
    return key;
}

static CBlock MakeBlock(
    const uint256& parent,
    int height,
    const std::vector<CScript>& records)
{
    CBlock block;

    block.nVersion = 4;
    block.hashPrevBlock = parent;
    block.nTime = 1700000000 + height;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce = height;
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

    for (const auto& script : records) {
        CMutableTransaction tx;
        tx.vout.emplace_back(0, CScript() << OP_TRUE);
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

    explicit History(
        const uint256& genesis,
        const std::vector<CScript>& atHeight3,
        int tip = 7)
    {
        blocks.resize(tip + 1);
        hashes.resize(tip + 1);
        hashes[0] = genesis;

        for (int h = 1; h <= tip; ++h) {
            blocks[h] = MakeBlock(
                hashes[h-1], h,
                h == 3 ? atHeight3 :
                    std::vector<CScript>{});

            hashes[h] = blocks[h].GetHash();
        }

        indexes.reserve(tip + 1);

        for (int h = 0; h <= tip; ++h) {
            indexes.emplace_back(new CBlockIndex());

            CBlockIndex* index = indexes.back().get();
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
            if (index.nHeight < 1 ||
                static_cast<size_t>(index.nHeight) >=
                    blocks.size())
                return false;

            const int h = index.nHeight;

            if (index.GetBlockHash() != hashes[h])
                return false;

            output = blocks[h];
            return true;
        };
    }
};

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;
        using namespace vinbeacon;

        const uint256 genesis = uint256S("01");
        const CKey issuer = Key(7);
        const CKey attacker = Key(8);

        const std::vector<unsigned char> firstKey(48, 0x11);
        const std::vector<unsigned char> nextKey(48, 0x22);

        CommitteeEpoch bootstrap;
        bootstrap.genesis = genesis;
        bootstrap.sourceHeight = 0;
        bootstrap.sourceHash = genesis;
        bootstrap.activationHeight = 1;
        bootstrap.retirementHeight = 5;
        bootstrap.publicKey = firstKey;

        CommitteeRecord rotation;
        rotation.genesis = genesis;
        rotation.activationHeight = 5;
        rotation.retirementHeight = 12;
        rotation.sequence = 1;
        rotation.publicKey = nextKey;

        check(SignCommitteeRecord(rotation, issuer),
              "bootstrap issuer signed rotation");

        CScript rotationScript;

        const bool encoded =
            MakeCommitteeRecordScript(
                rotation, rotationScript);

        History valid(
            genesis,
            encoded ? std::vector<CScript>{rotationScript}
                    : std::vector<CScript>{});

        auto replay = [&](
            const History& history,
            const CPubKey& trustedIssuer,
            const uint256& trustedGenesis,
            size_t budget,
            const vinparticipation::BlockReader& reader,
            std::vector<CommitteeEpoch>& output)
        {
            return ReconstructSignedCommitteeHistory(
                history.Parent(),
                trustedGenesis,
                bootstrap,
                trustedIssuer,
                reader,
                budget,
                output);
        };

        std::vector<CommitteeEpoch> epochs;

        check(encoded &&
              replay(valid, issuer.GetPubKey(),
                     genesis, 7, valid.Reader(), epochs) &&
              epochs.size() == 2,
              "signed rotation reconstructed from blocks");

        std::vector<unsigned char> selected;

        check(ResolveAuthenticatedCommitteeKey(
                  valid.Parent(), genesis, epochs, selected) &&
              selected == nextKey,
              "rotated committee selected at height eight");

        check(epochs.size() == 2 &&
              epochs[1].sourceHeight == 3 &&
              epochs[1].sourceHash == valid.hashes[3] &&
              epochs[1].activationHeight == 5,
              "rotation bound to historical source block");

        auto reject = [&](
            const History& history,
            const CPubKey& authority,
            const uint256& chainGenesis,
            size_t budget,
            const vinparticipation::BlockReader& reader,
            const char* label)
        {
            std::vector<CommitteeEpoch> result = {bootstrap};

            const bool accepted = replay(
                history, authority,
                chainGenesis, budget, reader, result);

            check(!accepted && result.empty(), label);
        };

        History noRotation(genesis, {});

        reject(noRotation, issuer.GetPubKey(),
               genesis, 7, noRotation.Reader(),
               "expired bootstrap without rotation rejected");

        auto variant = [&](CommitteeRecord record,
                           const CKey& signer)
        {
            SignCommitteeRecord(record, signer);

            CScript script;
            MakeCommitteeRecordScript(record, script);
            return script;
        };

        History wrongIssuer(
            genesis, {variant(rotation, attacker)});

        reject(wrongIssuer, issuer.GetPubKey(),
               genesis, 7, wrongIssuer.Reader(),
               "unauthorized issuer rotation rejected");

        auto alteredKey = rotation;
        alteredKey.publicKey[0] ^= 1;

        CScript alteredKeyScript;
        MakeCommitteeRecordScript(
            alteredKey, alteredKeyScript);

        History changedKey(genesis, {alteredKeyScript});

        reject(changedKey, issuer.GetPubKey(),
               genesis, 7, changedKey.Reader(),
               "modified committee key rejected");

        auto alteredSig = rotation;
        alteredSig.signature[20] ^= 1;

        CScript alteredSigScript;
        MakeCommitteeRecordScript(
            alteredSig, alteredSigScript);

        History changedSignature(
            genesis, {alteredSigScript});

        reject(changedSignature, issuer.GetPubKey(),
               genesis, 7, changedSignature.Reader(),
               "modified authorization signature rejected");

        auto wrongGenesisRecord = rotation;
        wrongGenesisRecord.genesis = uint256S("999");

        History wrongGenesis(
            genesis, {variant(wrongGenesisRecord, issuer)});

        reject(wrongGenesis, issuer.GetPubKey(),
               genesis, 7, wrongGenesis.Reader(),
               "foreign-chain committee record rejected");

        auto wrongSequence = rotation;
        wrongSequence.sequence = 2;

        History sequenceSkipped(
            genesis, {variant(wrongSequence, issuer)});

        reject(sequenceSkipped, issuer.GetPubKey(),
               genesis, 7, sequenceSkipped.Reader(),
               "skipped committee sequence rejected");

        auto overlapping = rotation;
        overlapping.activationHeight = 4;

        History overlap(
            genesis, {variant(overlapping, issuer)});

        reject(overlap, issuer.GetPubKey(),
               genesis, 7, overlap.Reader(),
               "overlapping committee intervals rejected");

        auto gapRecord = rotation;
        gapRecord.activationHeight = 6;

        History gap(
            genesis, {variant(gapRecord, issuer)});

        reject(gap, issuer.GetPubKey(),
               genesis, 7, gap.Reader(),
               "committee activation gap rejected");

        auto early = rotation;
        early.activationHeight = 3;

        History earlyActivation(
            genesis, {variant(early, issuer)});

        reject(earlyActivation, issuer.GetPubKey(),
               genesis, 7, earlyActivation.Reader(),
               "rotation active before source block rejected");

        History duplicate(
            genesis, {rotationScript, rotationScript});

        reject(duplicate, issuer.GetPubKey(),
               genesis, 7, duplicate.Reader(),
               "duplicate signed rotations rejected");

        const std::vector<unsigned char> malformedBytes = {
            'V','I','N','K',1
        };

        const CScript malformedScript =
            CScript() << OP_RETURN << malformedBytes;

        History malformed(
            genesis, {malformedScript});

        reject(malformed, issuer.GetPubKey(),
               genesis, 7, malformed.Reader(),
               "malformed recognized VINK rejected");

        const auto missingBlock =
            [&](const CBlockIndex& index, CBlock& output)
        {
            if (index.nHeight == 2)
                return false;

            return valid.Reader()(index, output);
        };

        reject(valid, issuer.GetPubKey(),
               genesis, 7, missingBlock,
               "missing historical block rejected");

        const auto alteredHeader =
            [&](const CBlockIndex& index, CBlock& output)
        {
            if (!valid.Reader()(index, output))
                return false;

            if (index.nHeight == 2)
                ++output.nTime;

            return true;
        };

        reject(valid, issuer.GetPubKey(),
               genesis, 7, alteredHeader,
               "altered historical header rejected");

        reject(valid, issuer.GetPubKey(),
               genesis, 2, valid.Reader(),
               "insufficient replay budget rejected");

        reject(valid, issuer.GetPubKey(),
               uint256S("999"), 7, valid.Reader(),
               "incorrect trusted genesis rejected");

        reject(valid, attacker.GetPubKey(),
               genesis, 7, valid.Reader(),
               "incorrect trusted bootstrap issuer rejected");

        std::cout << "CHECKS: " << checks << '\n';
        std::cout << "FAILURES: " << failures << '\n';
    }

    ECC_Stop();

    return failures == 0 && checks == 20 ? 0 : 1;
}
