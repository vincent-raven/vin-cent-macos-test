#include "vinparticipationstate.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "consensus/merkle.h"
#include "hash.h"
#include "key.h"
#include "primitives/block.h"
#include "random.h"
#include "script/standard.h"

#include <iostream>
#include <string>
#include <vector>

// VIN_INTEGRATED_BLOCKSMITH_REGRESSION_V1
// Permanent standalone regression fixture.
// Synthetic blocks and trusted fixture inputs only.
// No node, wallet, payout or consensus hooks.

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> secret(32, 0);
    secret.back() = n;
    CKey key;
    key.Set(secret.begin(), secret.end(), true);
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
    return issuer.SignCompact(vinpulse::Digest(p), p.signature);
}

static bool EvidenceFor(
    vinparticipation::Evidence& e,
    const vinpulse::Pulse& p,
    const CKey& key,
    const uint256& anchor)
{
    e = vinparticipation::Evidence();
    e.genesis = p.genesis;
    e.accountId = p.accountId;
    e.nodeId = p.nodeId;
    e.authorizationSequence = p.sequence;
    e.authorizationDigest = vinpulse::Digest(p);
    e.anchorHeight = 1;
    e.anchorHash = anchor;
    return vinparticipation::Sign(e, key);
}

static void UpdateMerkle(CBlock& block)
{
    block.hashMerkleRoot = BlockMerkleRoot(block);
}

static CBlock Candidate(const uint256& parent)
{
    CBlock block;
    block.nVersion = 4;
    block.hashPrevBlock = parent;
    block.nTime = 1700000000;
    block.nBits = 0x207fffff;
    block.nHeight = 3;
    block.nNonce = 1;
    block.nNonce64 = 2;
    block.mix_hash = uint256S("55");

    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << 3 << OP_0;
    cb.vout.emplace_back(
        5000000000, CScript() << OP_TRUE);

    block.vtx.push_back(
        MakeTransactionRef(std::move(cb)));
    UpdateMerkle(block);
    return block;
}

static bool SignBlock(
    const CBlock& unsignedBlock,
    const uint256& genesis,
    uint64_t account,
    const CKey& key,
    CBlock& result)
{
    uint256 candidate;

    if (!vinproducer::UnsignedCandidate(
            unsignedBlock, candidate))
        return false;

    vinproducer::Proof proof;
    proof.genesis = genesis;
    proof.height = unsignedBlock.nHeight;
    proof.parent = unsignedBlock.hashPrevBlock;
    proof.account = account;
    proof.node = NodeId(key);
    proof.candidate = candidate;

    if (!vinproducer::Sign(proof, key))
        return false;

    result = unsignedBlock;
    return vinproducer::AttachProof(result, proof);
}

static bool VerifyBlocksmith(
    const vinparticipation::ReplayState& parent,
    const CBlock& block,
    const uint256& trustedGenesis,
    const uint256& trustedSeed,
    int winnerCount)
{
    if (winnerCount < 1 ||
        parent.Height() < 0 ||
        block.hashPrevBlock != parent.TipHash() ||
        int64_t(block.nHeight) != parent.Height() + 1)
        return false;

    vinproducer::Proof proof;
    uint256 reconstructed;

    if (!vinproducer::ExtractProof(
            block, proof, reconstructed))
        return false;

    if (!parent.IsSelectedAccountNode(
            trustedSeed, winnerCount,
            proof.account, proof.node))
        return false;

    return vinproducer::Verify(
        proof, trustedGenesis, parent.Height() + 1,
        parent.TipHash(), reconstructed);
}

int main()
{
    RandomInit();
    ECC_Start();

    int checks = 0;
    int failures = 0;

    {
        ECCVerifyHandle verifyHandle;

        auto check = [&](bool result, const char* label) {
            ++checks;
            std::cout << (result ? "PASS: " : "FAIL: ")
                      << label << '\n';
            if (!result)
                ++failures;
        };

        using namespace vinparticipation;

        const uint256 genesis = uint256S("01");
        const uint256 b1 = uint256S("11");
        const uint256 b2 = uint256S("12");

        const CKey issuer = Key(2);
        const CKey a = Key(1);
        const CKey b = Key(3);
        const CKey c = Key(4);
        const CKey outsider = Key(5);

        vinpulse::Pulse pa, pb, pc;

        check(Registration(pa, issuer, a, genesis, 100),
              "account 100 first credential signed");
        check(Registration(pb, issuer, b, genesis, 100),
              "account 100 second credential signed");
        check(Registration(pc, issuer, c, genesis, 200),
              "account 200 credential signed");

        Evidence ea, eb, ec;

        check(EvidenceFor(ea, pa, a, b1),
              "first participation evidence signed");
        check(EvidenceFor(eb, pb, b, b1),
              "second participation evidence signed");
        check(EvidenceFor(ec, pc, c, b1),
              "third participation evidence signed");

        ReplayState parent(genesis, issuer.GetPubKey(), 5, 10);

        check(parent.Append(1, b1, genesis, {pa, pb, pc}, {}),
              "signed registrations replayed");
        check(parent.Append(2, b2, b1, {}, {ea, eb, ec}),
              "signed participation replayed");

        std::vector<Entry> eligible;
        check(parent.Eligible(eligible) && eligible.size() == 3,
              "three qualifying nodes reconstructed");

        const uint256 baseSeed = uint256S("abcd");
        std::vector<uint64_t> winners;

        check(parent.SelectBlocksmithAccounts(
                  baseSeed, 2, winners) &&
              winners == std::vector<uint64_t>({100, 200}),
              "three nodes give two account selections");

        uint256 seed100, seed200;
        bool found100 = false, found200 = false;

        for (unsigned i = 1; i <= 256; ++i) {
            const uint256 seed = uint256S(std::to_string(i));

            if (!parent.SelectBlocksmithAccounts(
                    seed, 1, winners) || winners.size() != 1)
                break;

            if (winners[0] == 100 && !found100) {
                seed100 = seed;
                found100 = true;
            }

            if (winners[0] == 200 && !found200) {
                seed200 = seed;
                found200 = true;
            }
        }

        check(found100 && found200,
              "independent seeds select both accounts");

        const CBlock unsignedBlock = Candidate(b2);
        CBlock signedA, signedB, signedC;

        check(SignBlock(unsignedBlock, genesis, 100, a, signedA),
              "first node signs candidate");
        check(SignBlock(unsignedBlock, genesis, 100, b, signedB),
              "second node signs candidate");
        check(SignBlock(unsignedBlock, genesis, 200, c, signedC),
              "third node signs candidate");

        check(VerifyBlocksmith(parent, signedA, genesis, seed100, 1),
              "selected account 100 first node accepted");
        check(VerifyBlocksmith(parent, signedB, genesis, seed100, 1),
              "selected account 100 second node accepted");
        check(VerifyBlocksmith(parent, signedC, genesis, seed200, 1),
              "selected account 200 node accepted");

        check(!VerifyBlocksmith(parent, signedC, genesis, seed100, 1),
              "unselected account 200 rejected");
        check(!VerifyBlocksmith(parent, signedA, genesis, seed200, 1),
              "unselected account 100 rejected");

        CBlock changed;

        check(SignBlock(unsignedBlock, genesis, 200, a, changed) &&
              !VerifyBlocksmith(parent, changed, genesis, baseSeed, 2),
              "node cannot falsely claim another account");

        check(SignBlock(unsignedBlock, genesis, 100, outsider, changed) &&
              !VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "outsider node rejected");

        changed = signedA;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            ++cb.vout[0].nValue;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "reward amount tampering rejected");

        changed = signedA;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout[0].scriptPubKey = CScript() << OP_FALSE;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "reward destination tampering rejected");

        changed = signedA;
        changed.hashPrevBlock = uint256S("ff");
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "wrong parent rejected");

        changed = signedA;
        ++changed.nHeight;
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "wrong block height rejected");

        changed = signedA;
        ++changed.nNonce;
        ++changed.nNonce64;
        changed.mix_hash = uint256S("99");
        check(VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "nonce changes preserve authorization");

        check(!VerifyBlocksmith(
                  parent, signedA, uint256S("ff"), seed100, 1),
              "incorrect trusted genesis rejected");

        check(!VerifyBlocksmith(
                  parent, signedA, genesis, seed100, 0),
              "invalid winner count rejected");

        changed = signedA;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.pop_back();
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "missing VINB proof rejected");

        changed = signedA;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.push_back(cb.vout.back());
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "duplicate VINB proof rejected");

        vinproducer::Proof proof;
        uint256 recovered;

        const bool extracted =
            vinproducer::ExtractProof(signedA, proof, recovered);

        if (extracted && proof.signature.size() == 65)
            proof.signature[0] = 0;

        changed = unsignedBlock;

        check(extracted &&
              vinproducer::AttachProof(changed, proof) &&
              !VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "invalid compact-signature header rejected");

        ReplayState missingEvidence(
            genesis, issuer.GetPubKey(), 5, 10);

        check(missingEvidence.Append(
                  1, b1, genesis, {pa, pb, pc}, {}) &&
              missingEvidence.Append(
                  2, b2, b1, {}, {ec}),
              "independent replay with missing evidence created");

        check(!VerifyBlocksmith(
                  missingEvidence, signedA, genesis, baseSeed, 2),
              "registration without activity cannot produce");

        check(VerifyBlocksmith(
                  missingEvidence, signedC, genesis, baseSeed, 2),
              "participating account remains eligible");

        changed = signedA;
        ++changed.nTime;
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "timestamp tampering rejected");

        changed = signedA;
        ++changed.nBits;
        check(!VerifyBlocksmith(parent, changed, genesis, seed100, 1),
              "difficulty tampering rejected");
    }

    ECC_Stop();

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return failures == 0 && checks == 36 ? 0 : 1;
}
