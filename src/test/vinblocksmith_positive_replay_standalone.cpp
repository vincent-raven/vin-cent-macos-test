
// VIN_BLOCKSMITH_POSITIVE_REPLAY_REGRESSION_V1
// Real signed VINP2/VINE records in synthetic historical blocks.
// Non-enforcing. Does not establish consensus acceptance or
// authenticate the externally supplied lottery seed.

#include "vinblocksmithreplayvalidator.h"
#include "vinparticipationstate.h"
#include "vinparticipationwire.h"
#include "vinpulse.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "chain.h"
#include "hash.h"
#include "key.h"
#include "random.h"
#include "script/standard.h"
#include "consensus/merkle.h"

#include <algorithm>
#include <cstdint>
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

static CKey Key(unsigned char number)
{
    std::vector<unsigned char> bytes(32, 0);
    bytes.back() = number;
    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);
    return key;
}

static uint160 NodeId(const CKey& key)
{
    return Hash160(GetScriptForDestination(
        CKeyID(key.GetPubKey().GetID())));
}

static bool Registration(
    vinpulse::Pulse& p,
    const CKey& issuer,
    const CKey& node,
    const uint256& genesis,
    uint64_t account)
{
    p = vinpulse::Pulse();
    p.genesis = genesis;
    p.accountId = account;
    p.nodeId = NodeId(node);
    p.enabled = true;
    p.startHeight = 1;
    p.endHeight = 50;
    p.sequence = 1;
    return issuer.SignCompact(
        vinpulse::Digest(p), p.signature);
}

static bool Activity(
    vinparticipation::Evidence& e,
    const vinpulse::Pulse& p,
    const CKey& node,
    int64_t anchorHeight,
    const uint256& anchorHash)
{
    e = vinparticipation::Evidence();
    e.genesis = p.genesis;
    e.accountId = p.accountId;
    e.nodeId = p.nodeId;
    e.authorizationSequence = p.sequence;
    e.authorizationDigest = vinpulse::Digest(p);
    e.anchorHeight = anchorHeight;
    e.anchorHash = anchorHash;
    return vinparticipation::Sign(e, node);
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

    for (const CScript& script : records) {
        CMutableTransaction tx;
        tx.vout.emplace_back(
            0, CScript() << OP_TRUE);
        tx.vout.emplace_back(0, script);
        block.vtx.push_back(
            MakeTransactionRef(std::move(tx)));
    }

    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

static bool SignedCandidate(
    CBlock& output,
    const uint256& genesis,
    const uint256& parent,
    int height,
    uint64_t account,
    const CKey& node)
{
    output = MakeBlock(parent, height, {});

    uint256 commitment;
    if (!vinproducer::UnsignedCandidate(
            output, commitment))
        return false;

    vinproducer::Proof proof;
    proof.genesis = genesis;
    proof.height = height;
    proof.parent = parent;
    proof.account = account;
    proof.node = NodeId(node);
    proof.candidate = commitment;

    return vinproducer::Sign(proof, node) &&
           vinproducer::AttachProof(output, proof);
}

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;
        using namespace vinparticipation;

        const uint256 genesis = uint256S("01");
        const uint256 seed = uint256S("abcd");

        const CKey issuer = Key(2);
        const CKey nodeA = Key(1);
        const CKey nodeB = Key(3);
        const CKey nodeC = Key(4);
        const CKey nodeD = Key(5);

        vinpulse::Pulse pa, pb, pc, pd;

        const bool registrations =
            Registration(pa, issuer, nodeA, genesis, 100) &&
            Registration(pb, issuer, nodeB, genesis, 100) &&
            Registration(pc, issuer, nodeC, genesis, 200) &&
            Registration(pd, issuer, nodeD, genesis, 300);

        check(registrations,
              "four signed account/node registrations");

        CScript sa, sb, sc, sd;
        const bool registrationScripts =
            registrations &&
            vinpulse::MakeRegistrationScript(pa, sa) &&
            vinpulse::MakeRegistrationScript(pb, sb) &&
            vinpulse::MakeRegistrationScript(pc, sc) &&
            vinpulse::MakeRegistrationScript(pd, sd);

        check(registrationScripts,
              "canonical VINP2 registration scripts encoded");

        std::vector<CBlock> blocks(8);
        std::vector<uint256> hashes(8);
        hashes[0] = genesis;

        blocks[1] = MakeBlock(
            genesis, 1, {sa, sb, sc});
        hashes[1] = blocks[1].GetHash();

        Evidence ea, eb, ec, ed;
        const bool initialEvidence =
            Activity(ea, pa, nodeA, 1, hashes[1]) &&
            Activity(eb, pb, nodeB, 1, hashes[1]) &&
            Activity(ec, pc, nodeC, 1, hashes[1]);

        check(initialEvidence,
              "initial participation evidence signed");

        CScript sea, seb, sec;
        const bool initialScripts =
            initialEvidence &&
            MakeEvidenceScript(ea, sea) &&
            MakeEvidenceScript(eb, seb) &&
            MakeEvidenceScript(ec, sec);

        check(initialScripts,
              "canonical VINE evidence scripts encoded");

        blocks[2] = MakeBlock(
            hashes[1], 2, {sea, seb, sec});
        hashes[2] = blocks[2].GetHash();

        blocks[3] = MakeBlock(hashes[2], 3, {});
        hashes[3] = blocks[3].GetHash();

        blocks[4] = MakeBlock(hashes[3], 4, {});
        hashes[4] = blocks[4].GetHash();

        blocks[5] = MakeBlock(hashes[4], 5, {sd});
        hashes[5] = blocks[5].GetHash();

        const bool lateEvidence =
            Activity(ed, pd, nodeD, 5, hashes[5]);

        CScript sed;
        check(lateEvidence &&
              MakeEvidenceScript(ed, sed),
              "late account evidence signed and encoded");

        blocks[6] = MakeBlock(
            hashes[5], 6, {sed});
        hashes[6] = blocks[6].GetHash();

        vinpulse::Pulse revoked = pa;
        revoked.sequence = 2;
        revoked.enabled = false;
        revoked.signature.clear();

        CScript sr;
        const bool revocation =
            issuer.SignCompact(
                vinpulse::Digest(revoked),
                revoked.signature) &&
            vinpulse::MakeRegistrationScript(revoked, sr);

        check(revocation,
              "node A revocation signed and encoded");

        blocks[7] = MakeBlock(
            hashes[6], 7, {sr});
        hashes[7] = blocks[7].GetHash();

        bool linked = true;
        for (int h = 1; h <= 7; ++h) {
            linked &= (
                blocks[h].hashPrevBlock == hashes[h-1] &&
                blocks[h].GetHash() == hashes[h] &&
                BlockMerkleRoot(blocks[h]) ==
                    blocks[h].hashMerkleRoot
            );
        }

        check(linked,
              "seven historical block headers and Merkle roots match");

        std::vector<std::unique_ptr<CBlockIndex>> indexes;
        indexes.reserve(8);

        for (int h = 0; h <= 7; ++h) {
            indexes.emplace_back(new CBlockIndex());
            CBlockIndex* index = indexes.back().get();
            index->nHeight = h;
            index->phashBlock = &hashes[h];
            index->pprev =
                h ? indexes[h-1].get() : nullptr;
            index->BuildSkip();
        }

        const BlockReader reader =
            [&](const CBlockIndex& index, CBlock& output) {
                if (index.nHeight < 1 ||
                    index.nHeight > 7)
                    return false;

                const int height = index.nHeight;
                if (index.GetBlockHash() != hashes[height])
                    return false;

                output = blocks[height];
                return true;
            };

        ReplayState initial(
            genesis, issuer.GetPubKey(), 10, 10);

        ReplayState frozen = initial;
        ReplayState current = initial;

        const bool reconstructed =
            vinblocksmith::ReconstructAuthorizationStates(
                indexes[7].get(), initial, reader,
                8, 3, frozen, current);

        check(reconstructed,
              "signed historical block records replayed");

        std::vector<Entry> atCutoff;
        std::vector<Entry> atParent;

        check(reconstructed &&
              frozen.Eligible(atCutoff) &&
              atCutoff.size() == 3,
              "frozen snapshot has three qualified nodes");

        check(reconstructed &&
              current.Eligible(atParent) &&
              atParent.size() == 3,
              "current snapshot has B C and D");

        uint256 frozenRoot, currentRoot;
        check(reconstructed &&
              frozen.Commitment(frozenRoot) &&
              current.Commitment(currentRoot) &&
              frozenRoot != currentRoot,
              "independently reconstructed roots differ");

        std::vector<uint64_t> selected;
        check(reconstructed &&
              frozen.SelectBlocksmithAccounts(
                  seed, 2, selected) &&
              selected == std::vector<uint64_t>({100,200}),
              "frozen draw contains accounts 100 and 200");

        CBlock a, b, c, d;
        const bool candidates =
            SignedCandidate(a, genesis, hashes[7], 8, 100, nodeA) &&
            SignedCandidate(b, genesis, hashes[7], 8, 100, nodeB) &&
            SignedCandidate(c, genesis, hashes[7], 8, 200, nodeC) &&
            SignedCandidate(d, genesis, hashes[7], 8, 300, nodeD);

        check(candidates,
              "four canonical signed VINB candidates created");

        auto verify = [&](const CBlock& candidate) {
            return vinblocksmith::VerifyFromParentBranch(
                indexes[7].get(), initial,
                reader, 8, 3,
                candidate, genesis, seed, 2);
        };

        check(candidates && verify(b),
              "account 100 current node B accepted end-to-end");

        check(candidates && verify(c),
              "account 200 current node C accepted end-to-end");

        check(candidates && !verify(a),
              "revoked account 100 node A rejected");

        check(candidates && !verify(d),
              "late account 300 rejected from frozen draw");

        CBlock wrongClaim;
        check(candidates &&
              SignedCandidate(
                  wrongClaim, genesis, hashes[7],
                  8, 100, nodeC) &&
              !verify(wrongClaim),
              "node cannot claim another account");

        CBlock wrongParent = b;
        wrongParent.hashPrevBlock = hashes[6];

        check(candidates && !verify(wrongParent),
              "candidate with incorrect parent rejected");

        CBlock wrongHeight = b;
        wrongHeight.nHeight = 9;

        check(candidates && !verify(wrongHeight),
              "candidate with incorrect height rejected");

        const BlockReader missing =
            [&](const CBlockIndex& index, CBlock& output) {
                if (index.nHeight == 4)
                    return false;
                return reader(index, output);
            };

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  missing, 8, 3,
                  b, genesis, seed, 2),
              "missing historical block fails closed");

        const BlockReader altered =
            [&](const CBlockIndex& index, CBlock& output) {
                if (!reader(index, output))
                    return false;
                if (index.nHeight == 2)
                    ++output.nTime;
                return true;
            };

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  altered, 8, 3,
                  b, genesis, seed, 2),
              "modified historical block rejected");

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  reader, 2, 3,
                  b, genesis, seed, 2),
              "insufficient reconstruction budget rejected");

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  reader, 8, 7,
                  b, genesis, seed, 2),
              "invalid cutoff height rejected");

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  reader, 8, 3,
                  b, uint256S("999"), seed, 2),
              "incorrect trusted genesis rejected");

        check(candidates &&
              !vinblocksmith::VerifyFromParentBranch(
                  indexes[7].get(), initial,
                  reader, 8, 3,
                  b, genesis, uint256(), 2),
              "missing trusted seed rejected");

        check(!verify(
                  MakeBlock(hashes[7], 8, {})),
              "missing VINB proof rejected");

        check(reconstructed &&
              frozen.Height() == 3 &&
              frozen.TipHash() == hashes[3] &&
              current.Height() == 7 &&
              current.TipHash() == hashes[7],
              "frozen and current replay states independently bound");
    }

    ECC_Stop();

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return failures == 0 && checks == 28 ? 0 : 1;
}
