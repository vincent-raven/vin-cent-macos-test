
// VIN_BLOCKSMITH_FROZEN_CURRENT_REGRESSION_V1
// Standalone, non-enforcing test of the reusable validator.

#include "vinblocksmithvalidator.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "vinparticipationstate.h"
#include "vinpulse.h"
#include "key.h"
#include "random.h"
#include "hash.h"
#include "script/standard.h"
#include "consensus/merkle.h"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool valid, const char* label)
{
    ++checks;
    if (!valid) ++failures;
    std::cout << (valid ? "PASS: " : "FAIL: ")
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

static uint160 NodeId(const CKey& key)
{
    return Hash160(GetScriptForDestination(
        CKeyID(key.GetPubKey().GetID())));
}

static bool Register(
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

static CBlock Unsigned(
    const uint256& parent, int height)
{
    CBlock block;
    block.nVersion = 4;
    block.hashPrevBlock = parent;
    block.nTime = 1700000000;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce = 1;
    block.nNonce64 = 2;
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
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

static bool MakeCandidate(
    CBlock& out,
    const uint256& genesis,
    const uint256& parent,
    int height,
    uint64_t account,
    const CKey& node)
{
    out = Unsigned(parent, height);

    uint256 commitment;
    if (!vinproducer::UnsignedCandidate(out, commitment))
        return false;

    vinproducer::Proof proof;
    proof.genesis = genesis;
    proof.height = height;
    proof.parent = parent;
    proof.account = account;
    proof.node = NodeId(node);
    proof.candidate = commitment;

    return vinproducer::Sign(proof, node) &&
           vinproducer::AttachProof(out, proof);
}

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;
        using namespace vinparticipation;

        const uint256 genesis = uint256S("01");
        const uint256 b1 = uint256S("11");
        const uint256 b2 = uint256S("12");
        const uint256 b3 = uint256S("13");
        const uint256 b4 = uint256S("14");
        const uint256 b5 = uint256S("15");
        const uint256 b6 = uint256S("16");
        const uint256 b7 = uint256S("17");
        const uint256 seed = uint256S("abcd");

        const CKey issuer = Key(2);
        const CKey nodeA = Key(1);
        const CKey nodeB = Key(3);
        const CKey nodeC = Key(4);
        const CKey nodeD = Key(5);

        vinpulse::Pulse pa, pb, pc, pd;

        check(
            Register(pa, issuer, nodeA, genesis, 100) &&
            Register(pb, issuer, nodeB, genesis, 100) &&
            Register(pc, issuer, nodeC, genesis, 200) &&
            Register(pd, issuer, nodeD, genesis, 300),
            "four QPID credentials signed");

        Evidence ea, eb, ec, ed;

        check(
            Activity(ea, pa, nodeA, 1, b1) &&
            Activity(eb, pb, nodeB, 1, b1) &&
            Activity(ec, pc, nodeC, 1, b1) &&
            Activity(ed, pd, nodeD, 5, b5),
            "four participation records signed");

        ReplayState current(
            genesis, issuer.GetPubKey(), 10, 10);

        check(
            current.Append(1, b1, genesis, {pa,pb,pc}, {}) &&
            current.Append(2, b2, b1, {}, {ea,eb,ec}) &&
            current.Append(3, b3, b2, {}, {}),
            "pre-reveal eligibility reconstructed");

        const ReplayState frozen = current;

        std::vector<Entry> frozenEntries;
        check(frozen.Eligible(frozenEntries) &&
              frozenEntries.size() == 3,
              "three frozen qualifying nodes");

        std::vector<uint64_t> accounts;
        check(frozen.SelectBlocksmithAccounts(
                  seed, 2, accounts) &&
              accounts == std::vector<uint64_t>({100,200}),
              "two distinct frozen Blocksmith accounts");

        check(
            current.Append(4, b4, b3, {}, {}) &&
            current.Append(5, b5, b4, {pd}, {}) &&
            current.Append(6, b6, b5, {}, {ed}),
            "late account joined after freeze");

        vinpulse::Pulse revoked = pa;
        revoked.sequence = 2;
        revoked.enabled = false;
        revoked.signature.clear();

        check(
            issuer.SignCompact(
                vinpulse::Digest(revoked),
                revoked.signature) &&
            current.Append(7, b7, b6, {revoked}, {}),
            "node A revocation replayed");

        std::vector<Entry> now;
        check(current.Eligible(now) && now.size() == 3,
              "current B/C/D qualification reconstructed");

        CBlock a,b,c,d;
        const bool produced =
            MakeCandidate(a, genesis, b7, 8, 100, nodeA) &&
            MakeCandidate(b, genesis, b7, 8, 100, nodeB) &&
            MakeCandidate(c, genesis, b7, 8, 200, nodeC) &&
            MakeCandidate(d, genesis, b7, 8, 300, nodeD);

        check(produced, "four signed VINB candidates created");

        auto valid = [&](const CBlock& candidate) {
            return vinblocksmith::VerifyCandidateAuthorization(
                frozen, current, candidate,
                genesis, seed, 2);
        };

        if (produced) {
            check(!valid(a), "revoked node rejected");
            check(valid(b), "account 100 node B accepted");
            check(valid(c), "account 200 node C accepted");
            check(!valid(d), "late account 300 rejected");

            CBlock claimed;
            check(
                MakeCandidate(
                    claimed, genesis, b7, 8, 100, nodeC) &&
                !valid(claimed),
                "node cannot impersonate another account");

            CBlock wrongParent = b;
            wrongParent.hashPrevBlock = b6;
            check(!valid(wrongParent), "wrong parent rejected");

            CBlock wrongHeight = b;
            wrongHeight.nHeight = 9;
            check(!valid(wrongHeight), "wrong height rejected");

            check(!vinblocksmith::VerifyCandidateAuthorization(
                frozen, current, b, uint256S("999"), seed, 2),
                "wrong genesis rejected");

            check(!vinblocksmith::VerifyCandidateAuthorization(
                frozen, current, b, genesis, uint256(), 2),
                "missing seed rejected");

            check(!vinblocksmith::VerifyCandidateAuthorization(
                frozen, current, b, genesis, seed, 0),
                "zero winner count rejected");

            check(!valid(Unsigned(b7, 8)),
                  "missing VINB rejected");

            CBlock changed = b;
            CMutableTransaction cb(*changed.vtx[0]);
            ++cb.vout[0].nValue;
            changed.vtx[0] =
                MakeTransactionRef(std::move(cb));
            changed.hashMerkleRoot = BlockMerkleRoot(changed);
            check(!valid(changed), "reward tampering rejected");

            CBlock wrongGenesis;
            check(
                MakeCandidate(
                    wrongGenesis, uint256S("999"),
                    b7, 8, 100, nodeB) &&
                !valid(wrongGenesis),
                "wrong-genesis VINB signature rejected");
        }

        check(
            frozen.Height() == 3 &&
            frozen.TipHash() == b3 &&
            current.Height() == 7 &&
            current.TipHash() == b7,
            "frozen and current states remain independent");
    }

    ECC_Stop();

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    // Fixed: every failed assertion increments failures.
    return failures == 0 && checks == 23 ? 0 : 1;
}
