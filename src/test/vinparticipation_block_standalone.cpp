#include "vinparticipationblock.h"
#include "vinparticipationwire.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"
#include <iostream>
#include <vector>

int main()
{
    ECC_Start();
    int failures = 0;
    {
        ECCVerifyHandle verifyHandle;
        using namespace vinparticipation;
        auto check = [&](bool ok, const char* label) {
            std::cout << (ok ? "PASS: " : "FAIL: ") << label << '\n';
            if (!ok) ++failures;
        };

        std::vector<unsigned char> secret(32, 0);
        secret.back() = 1;
        CKey node;
        node.Set(secret.begin(), secret.end(), true);
        secret.back() = 2;
        CKey issuer;
        issuer.Set(secret.begin(), secret.end(), true);
        const auto genesis = uint256S("01");

        auto makeBlock = [&](const uint256& previous, uint32_t height,
                             const std::vector<CScript>& scripts) {
            CBlock block;
            block.nVersion = 1;
            block.nTime = 1;
            block.nBits = 0x207fffff;
            block.nNonce = height;
            block.nHeight = height;
            block.hashPrevBlock = previous;

            CMutableTransaction base;
            base.nLockTime = height * 16;
            base.vout.emplace_back(0, CScript() << OP_TRUE);
            block.vtx.push_back(MakeTransactionRef(base));

            for (const auto& script : scripts) {
                CMutableTransaction tx;
                tx.nLockTime = height * 16 + block.vtx.size();
                tx.vout.emplace_back(0, script);
                block.vtx.push_back(MakeTransactionRef(tx));
            }
            block.hashMerkleRoot = BlockMerkleRoot(block);
            return block;
        };

        vinpulse::Pulse p;
        p.genesis = genesis;
        p.accountId = 100;
        p.nodeId = Hash160(GetScriptForDestination(
            CKeyID(node.GetPubKey().GetID())));
        p.enabled = true;
        p.startHeight = 1;
        p.endHeight = 50;
        p.sequence = 1;
        CScript registration;
        check(issuer.SignCompact(vinpulse::Digest(p), p.signature) &&
              vinpulse::MakeRegistrationScript(p, registration),
              "signed registration script fixture");

        const auto first = makeBlock(genesis, 1, {registration});
        const auto firstHash = first.GetHash();

        Evidence e;
        e.genesis = genesis;
        e.accountId = p.accountId;
        e.nodeId = p.nodeId;
        e.authorizationSequence = p.sequence;
        e.authorizationDigest = vinpulse::Digest(p);
        e.anchorHeight = 1;
        e.anchorHash = firstHash;
        CScript proof;
        check(Sign(e, node) && MakeEvidenceScript(e, proof),
              "signed block evidence fixture");

        const auto second = makeBlock(firstHash, 2, {proof});
        const auto secondHash = second.GetHash();
        ReplayState state(genesis, issuer.GetPubKey(), 5, 10);
        uint256 initialRoot;
        check(state.Commitment(initialRoot), "initial state commitment");

        check(!AppendAcceptedBlock(state, 1, first, uint256S("ff")) &&
              state.MatchesCommitment(initialRoot),
              "wrong accepted block hash rejected atomically");
        check(AppendAcceptedBlock(state, 1, first, firstHash),
              "registration extracted from block");
        uint256 parentRoot;
        check(state.Commitment(parentRoot), "parent state commitment");

        auto reject = [&](const CBlock& block, const uint256& expected,
                          const char* label) {
            check(!AppendAcceptedBlock(state, 2, block, expected) &&
                  state.Height() == 1 &&
                  state.MatchesCommitment(parentRoot), label);
        };

        auto omitted = second;
        omitted.vtx.pop_back();
        reject(omitted, secondHash,
               "omitted transaction rejected against original header");

        auto altered = second;
        CMutableTransaction changed(*altered.vtx.back());
        changed.vout[0].scriptPubKey = CScript() << OP_TRUE;
        altered.vtx.back() = MakeTransactionRef(changed);
        reject(altered, secondHash, "altered transaction rejected");

        altered.hashMerkleRoot = BlockMerkleRoot(altered);
        reject(altered, secondHash,
               "recomputed root cannot match accepted header hash");

        auto nullTx = second;
        nullTx.vtx.back() = CTransactionRef();
        reject(nullTx, secondHash, "null transaction rejected safely");

        auto emptyBlock = second;
        emptyBlock.vtx.clear();
        reject(emptyBlock, secondHash, "empty block rejected");

        auto wrongParent = second;
        wrongParent.hashPrevBlock = uint256S("fe");
        reject(wrongParent, wrongParent.GetHash(), "wrong parent rejected");

        auto mutated = second;
        mutated.vtx.push_back(mutated.vtx.back());
        mutated.vtx.push_back(mutated.vtx.back());
        bool mutation = false;
        mutated.hashMerkleRoot = BlockMerkleRoot(mutated, &mutation);
        check(mutation, "Merkle mutation fixture detected");
        reject(mutated, mutated.GetHash(), "Merkle mutation rejected");

        std::vector<unsigned char> encoded;
        check(EncodeEvidence(e, encoded), "malformed record fixture encoded");
        encoded[4] = 2;
        const auto malformed = makeBlock(firstHash, 2,
            {proof, CScript() << OP_RETURN << encoded});
        reject(malformed, malformed.GetHash(),
               "malformed evidence cannot leave partial activity");

        check(AppendAcceptedBlock(state, 2, second, secondHash),
              "valid evidence block appended");
        std::vector<Entry> entries;
        check(state.Eligible(entries) && entries.size() == 1 &&
              entries[0].accountId == p.accountId &&
              entries[0].nodeId == p.nodeId,
              "eligible entry derived from complete block data");

        // Little-endian account bytes contain the legacy VIN2 marker.
        auto collisionCredential = p;
        collisionCredential.accountId = UINT64_C(0x324e4956);
        CScript collisionRegistration;
        check(issuer.SignCompact(vinpulse::Digest(collisionCredential),
                                 collisionCredential.signature) &&
              vinpulse::MakeRegistrationScript(
                  collisionCredential, collisionRegistration),
              "marker collision credential fixture");

        const auto collisionFirst = makeBlock(
            genesis, 1, {collisionRegistration});
        const auto collisionFirstHash = collisionFirst.GetHash();
        Evidence collisionEvidence = e;
        collisionEvidence.accountId = collisionCredential.accountId;
        collisionEvidence.authorizationDigest =
            vinpulse::Digest(collisionCredential);
        collisionEvidence.anchorHash = collisionFirstHash;
        CScript collisionProof;
        check(Sign(collisionEvidence, node) &&
              MakeEvidenceScript(collisionEvidence, collisionProof),
              "valid signed evidence containing legacy marker");

        const auto collisionSecond = makeBlock(
            collisionFirstHash, 2, {collisionProof});
        ReplayState collisionState(genesis, issuer.GetPubKey(), 5, 10);
        std::vector<Entry> collisionEntries;
        check(AppendAcceptedBlock(collisionState, 1,
                                  collisionFirst, collisionFirstHash) &&
              AppendAcceptedBlock(collisionState, 2,
                                  collisionSecond, collisionSecond.GetHash()) &&
              collisionState.Eligible(collisionEntries) &&
              collisionEntries.size() == 1 &&
              collisionEntries[0].accountId == collisionCredential.accountId,
              "adapter separates evidence from embedded VIN2 bytes");

        ReplayState replay(genesis, issuer.GetPubKey(), 5, 10);
        uint256 root;
        check(AppendAcceptedBlock(replay, 1, first, firstHash) &&
              AppendAcceptedBlock(replay, 2, second, secondHash) &&
              state.Commitment(root) && replay.MatchesCommitment(root),
              "independent block replay agrees on commitment");
    }
    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
