#include "vinparticipationbranch.h"
#include "vinparticipationroot.h"
#include "vinqpid.h"
#include "chain.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include "key.h"
#include "vinparticipationwire.h"
#include "hash.h"
#include "script/standard.h"

#include <iostream>
#include <map>

int main()
{
    ECC_Start();
    int failures = 0;

    {
        ECCVerifyHandle verifyHandle;

        using namespace vinparticipation;

        auto check = [&](bool ok, const char* label) {
            std::cout << (ok ? "PASS: " : "FAIL: ")
                      << label << '\n';
            if (!ok)
                ++failures;
        };

        CPubKey issuer;
        check(vinqpid::GetRegtestIssuer(issuer),
              "regtest issuer available");

        const uint256 genesis = uint256S("01");
        ReplayState initial(genesis, issuer, 5, 10);

        auto makeBlock = [&](const uint256& prev,
                             int height,
                             uint32_t nonce) {
            CBlock block;
            block.nVersion = 1;
            block.nHeight = height;
            block.nTime = 1000 + height;
            block.nBits = 0x207fffff;
            block.nNonce = nonce;
            block.nNonce64 = nonce;
            block.mix_hash = uint256S(
                nonce == 22 ? "22" : "21");
            block.hashPrevBlock = prev;

            CMutableTransaction coinbase;
            coinbase.vin.resize(1);
            coinbase.vin[0].scriptSig =
                CScript() << height << OP_0;
            coinbase.vout.emplace_back(
                1, CScript() << OP_TRUE);

            block.vtx.push_back(
                MakeTransactionRef(coinbase));
            block.hashMerkleRoot = BlockMerkleRoot(block);
            return block;
        };

        const CBlock b1 = makeBlock(genesis, 1, 11);
        const uint256 h1 = b1.GetHash();

        const CBlock b2a = makeBlock(h1, 2, 21);
        const uint256 h2a = b2a.GetHash();

        const CBlock b2b = makeBlock(h1, 2, 22);
        const uint256 h2b = b2b.GetHash();

        check(h2a != h2b, "competing branches have distinct hashes");

        CBlockIndex genesisIndex;
        genesisIndex.nHeight = 0;
        genesisIndex.phashBlock = &genesis;

        CBlockIndex index1(b1);
        index1.nHeight = 1;
        index1.pprev = &genesisIndex;
        index1.phashBlock = &h1;

        CBlockIndex index2a(b2a);
        index2a.nHeight = 2;
        index2a.pprev = &index1;
        index2a.phashBlock = &h2a;

        CBlockIndex index2b(b2b);
        index2b.nHeight = 2;
        index2b.pprev = &index1;
        index2b.phashBlock = &h2b;

        const std::map<uint256, CBlock> blocks = {
            {h1, b1}, {h2a, b2a}, {h2b, b2b}
        };

        BlockReader reader = [&](const CBlockIndex& index,
                                 CBlock& block) {
            const auto found = blocks.find(index.GetBlockHash());
            if (found == blocks.end())
                return false;
            block = found->second;
            return true;
        };

        ReplayState resultA = initial;
        ReplayState resultB = initial;

        check(ReconstructParentBranch(
                  &index2a, initial, reader, 2, resultA) &&
              resultA.Height() == 2 &&
              resultA.TipHash() == h2a,
              "branch A reconstructed");

        check(ReconstructParentBranch(
                  &index2b, initial, reader, 2, resultB) &&
              resultB.Height() == 2 &&
              resultB.TipHash() == h2b,
              "branch B reconstructed");

        uint256 rootA, rootB;
        check(resultA.Commitment(rootA) &&
              resultB.Commitment(rootB) &&
              rootA != rootB,
              "different branch tips produce different commitments");

        check(initial.Height() == 0 &&
              initial.TipHash() == genesis,
              "genesis replay state unchanged");

        auto reject = [&](const CBlockIndex* parent,
                          const BlockReader& candidateReader,
                          size_t limit,
                          const char* label) {
            ReplayState output = resultA;
            uint256 beforeRoot, afterRoot;
            const bool before = output.Commitment(beforeRoot);
            const bool accepted = ReconstructParentBranch(
                parent, initial, candidateReader, limit, output);
            const bool after = output.Commitment(afterRoot);

            check(before && after && !accepted &&
                  output.Height() == 2 &&
                  output.TipHash() == h2a &&
                  beforeRoot == afterRoot, label);
        };

        reject(&index2a, reader, 1,
               "insufficient replay limit rejected atomically");

        reject(&index2a, reader, 0,
               "zero replay limit rejected atomically");

        BlockReader missing = [&](const CBlockIndex& index,
                                  CBlock& block) {
            if (index.GetBlockHash() == h1)
                return false;
            return reader(index, block);
        };

        reject(&index2a, missing, 2,
               "missing historical block rejected atomically");

        BlockReader incorrect = [&](const CBlockIndex& index,
                                    CBlock& block) {
            if (index.GetBlockHash() == h2a) {
                block = b2b;
                return true;
            }
            return reader(index, block);
        };

        reject(&index2a, incorrect, 2,
               "incorrect historical block rejected atomically");

        CBlockIndex broken = index2a;
        broken.pprev = &genesisIndex;

        reject(&broken, reader, 2,
               "broken parent height rejected atomically");

        CBlockIndex wrongGenesis;
        wrongGenesis.nHeight = 0;
        const uint256 otherGenesis = uint256S("03");
        wrongGenesis.phashBlock = &otherGenesis;

        CBlockIndex wrongBranch = index1;
        wrongBranch.pprev = &wrongGenesis;

        reject(&wrongBranch, reader, 2,
               "incorrect genesis ancestry rejected atomically");

        reject(nullptr, reader, 2,
               "null parent rejected atomically");

        reject(&index2a, BlockReader(), 2,
               "missing reader rejected atomically");


        // VIN_BRANCH_FINAL_BOUNDARY_TESTS_V1
        // The precise required ancestry count is permitted.
        ReplayState exactLimit = initial;
        check(ReconstructParentBranch(
                  &index2a, initial, reader, 2, exactLimit) &&
              exactLimit.Height() == 2 &&
              exactLimit.TipHash() == h2a,
              "exact ancestry replay limit accepted");

        // A genesis parent has no historical blocks to append.
        // This prototype requires a positive resource limit.
        ReplayState genesisOnly = resultA;
        check(ReconstructParentBranch(
                  &genesisIndex, initial, reader, 1, genesisOnly) &&
              genesisOnly.Height() == 0 &&
              genesisOnly.TipHash() == genesis,
              "genesis parent reconstructed");

        auto rejectInvalidInitial = [&](
            const ReplayState& invalidInitial,
            const char* label) {

            ReplayState unchanged = resultA;
            uint256 beforeRoot, afterRoot;

            const bool before =
                unchanged.Commitment(beforeRoot);

            const bool accepted = ReconstructParentBranch(
                &index2a, invalidInitial, reader, 2, unchanged);

            const bool after =
                unchanged.Commitment(afterRoot);

            check(before && after && !accepted &&
                  unchanged.Height() == resultA.Height() &&
                  unchanged.TipHash() == resultA.TipHash() &&
                  beforeRoot == afterRoot,
                  label);
        };

        ReplayState invalidIssuer(
            genesis, CPubKey(), 5, 10);

        rejectInvalidInitial(
            invalidIssuer,
            "invalid genesis issuer rejected atomically");

        ReplayState invalidWindow(
            genesis, issuer, 0, 10);

        rejectInvalidInitial(
            invalidWindow,
            "invalid replay window rejected atomically");

        ReplayState invalidAnchorAge(
            genesis, issuer, 5, 0);

        rejectInvalidInitial(
            invalidAnchorAge,
            "invalid anchor age rejected atomically");

        ReplayState differentGenesis(
            uint256S("ff"), issuer, 5, 10);

        rejectInvalidInitial(
            differentGenesis,
            "mismatched genesis rejected atomically");

        ReplayState nonGenesis = resultA;
        ReplayState unchangedOutput = resultB;
        uint256 beforeRoot, afterRoot;
        const bool before = unchangedOutput.Commitment(beforeRoot);
        const bool accepted = ReconstructParentBranch(
            &index2a, nonGenesis, reader, 2, unchangedOutput);
        const bool after = unchangedOutput.Commitment(afterRoot);

        check(before && after && !accepted &&
              unchangedOutput.Height() == resultB.Height() &&
              unchangedOutput.TipHash() == resultB.TipHash() &&
              beforeRoot == afterRoot,
              "non-genesis starting state rejected atomically");


        // VIN_BRANCH_SIGNED_EVIDENCE_V1
        // Two branches share the same signed authorization.
        // Only branch A includes authorized participation evidence.
        std::vector<unsigned char> keyBytes(32, 0);
        keyBytes.back() = 1;
        CKey participantKey;
        participantKey.Set(keyBytes.begin(), keyBytes.end(), true);

        keyBytes.back() = 2;
        CKey issuerKey;
        issuerKey.Set(keyBytes.begin(), keyBytes.end(), true);

        vinpulse::Pulse credential;
        credential.genesis = genesis;
        credential.accountId = 100;
        credential.nodeId = Hash160(GetScriptForDestination(
            CKeyID(participantKey.GetPubKey().GetID())));
        credential.enabled = true;
        credential.startHeight = 1;
        credential.endHeight = 50;
        credential.sequence = 1;

        CScript registrationScript;
        const bool signedRegistration =
            issuerKey.SignCompact(
                vinpulse::Digest(credential),
                credential.signature) &&
            vinpulse::MakeRegistrationScript(
                credential, registrationScript);

        check(signedRegistration,
              "branch credential signed and encoded");

        CBlock registrationBlock = makeBlock(genesis, 1, 31);
        {
            CMutableTransaction cb(*registrationBlock.vtx[0]);
            cb.vout.emplace_back(0, registrationScript);
            registrationBlock.vtx[0] = MakeTransactionRef(cb);
            registrationBlock.hashMerkleRoot =
                BlockMerkleRoot(registrationBlock);
        }

        const uint256 registrationHash =
            registrationBlock.GetHash();

        Evidence participation;
        participation.genesis = genesis;
        participation.accountId = credential.accountId;
        participation.nodeId = credential.nodeId;
        participation.authorizationSequence =
            credential.sequence;
        participation.authorizationDigest =
            vinpulse::Digest(credential);
        participation.anchorHeight = 1;
        participation.anchorHash = registrationHash;

        CScript evidenceScript;
        const bool signedEvidence =
            Sign(participation, participantKey) &&
            MakeEvidenceScript(participation, evidenceScript);

        check(signedEvidence,
              "branch participation evidence signed and encoded");

        CBlock evidenceA =
            makeBlock(registrationHash, 2, 41);
        {
            CMutableTransaction cb(*evidenceA.vtx[0]);
            cb.vout.emplace_back(0, evidenceScript);
            evidenceA.vtx[0] = MakeTransactionRef(cb);
            evidenceA.hashMerkleRoot = BlockMerkleRoot(evidenceA);
        }

        const CBlock evidenceB =
            makeBlock(registrationHash, 2, 42);

        const uint256 evidenceHashA = evidenceA.GetHash();
        const uint256 evidenceHashB = evidenceB.GetHash();

        check(evidenceHashA != evidenceHashB,
              "signed-evidence branches have different hashes");

        CBlockIndex registrationIndex(registrationBlock);
        registrationIndex.nHeight = 1;
        registrationIndex.pprev = &genesisIndex;
        registrationIndex.phashBlock = &registrationHash;

        CBlockIndex evidenceIndexA(evidenceA);
        evidenceIndexA.nHeight = 2;
        evidenceIndexA.pprev = &registrationIndex;
        evidenceIndexA.phashBlock = &evidenceHashA;

        CBlockIndex evidenceIndexB(evidenceB);
        evidenceIndexB.nHeight = 2;
        evidenceIndexB.pprev = &registrationIndex;
        evidenceIndexB.phashBlock = &evidenceHashB;

        const std::map<uint256, CBlock> evidenceBlocks = {
            {registrationHash, registrationBlock},
            {evidenceHashA, evidenceA},
            {evidenceHashB, evidenceB}
        };

        BlockReader evidenceReader =
            [&](const CBlockIndex& index, CBlock& block) {
                const auto found =
                    evidenceBlocks.find(index.GetBlockHash());
                if (found == evidenceBlocks.end())
                    return false;
                block = found->second;
                return true;
            };

        ReplayState evidenceGenesis(
            genesis, issuerKey.GetPubKey(), 5, 10);
        ReplayState replayA = evidenceGenesis;
        ReplayState replayB = evidenceGenesis;

        const bool replayedA = ReconstructParentBranch(
            &evidenceIndexA, evidenceGenesis,
            evidenceReader, 2, replayA);

        const bool replayedB = ReconstructParentBranch(
            &evidenceIndexB, evidenceGenesis,
            evidenceReader, 2, replayB);

        check(replayedA && replayedB,
              "both signed-evidence branches reconstructed");

        std::vector<Entry> eligibleA;
        std::vector<Entry> eligibleB;

        check(replayedA &&
              replayA.Eligible(eligibleA) &&
              eligibleA.size() == 1 &&
              eligibleA[0].accountId == 100 &&
              eligibleA[0].nodeId == credential.nodeId,
              "branch A derives one eligible account");

        check(replayedB &&
              replayB.Eligible(eligibleB) &&
              eligibleB.empty(),
              "branch B has no eligible account");

        uint256 evidenceRootA, evidenceRootB;
        check(replayedA && replayedB &&
              replayA.Commitment(evidenceRootA) &&
              replayB.Commitment(evidenceRootB) &&
              evidenceRootA != evidenceRootB,
              "signed-evidence branches produce different roots");

        check(replayA.TipHash() == evidenceHashA &&
              replayB.TipHash() == evidenceHashB &&
              evidenceGenesis.Height() == 0 &&
              evidenceGenesis.TipHash() == genesis,
              "branch evidence stays isolated");


        // VIN_BRANCH_INVALID_EVIDENCE_V1
        // Valid evidence followed by an invalid record must
        // reject the entire candidate branch atomically.

        auto testInvalidEvidence = [&](
            const CScript& invalidScript,
            const char* label) {

            CBlock invalidBlock = evidenceA;

            CMutableTransaction cb(*invalidBlock.vtx[0]);
            cb.vout.emplace_back(0, invalidScript);
            invalidBlock.vtx[0] = MakeTransactionRef(cb);

            invalidBlock.hashMerkleRoot =
                BlockMerkleRoot(invalidBlock);

            const uint256 invalidHash =
                invalidBlock.GetHash();

            CBlockIndex invalidIndex(invalidBlock);
            invalidIndex.nHeight = 2;
            invalidIndex.pprev = &registrationIndex;
            invalidIndex.phashBlock = &invalidHash;

            BlockReader invalidReader =
                [&](const CBlockIndex& index, CBlock& block) {
                    if (index.GetBlockHash() == registrationHash) {
                        block = registrationBlock;
                        return true;
                    }
                    if (index.GetBlockHash() == invalidHash) {
                        block = invalidBlock;
                        return true;
                    }
                    return false;
                };

            ReplayState unchanged = replayB;
            uint256 beforeRoot, afterRoot;

            const bool before =
                unchanged.Commitment(beforeRoot);

            const bool accepted = ReconstructParentBranch(
                &invalidIndex, evidenceGenesis,
                invalidReader, 2, unchanged);

            const bool after =
                unchanged.Commitment(afterRoot);

            check(before && after && !accepted &&
                  unchanged.Height() == replayB.Height() &&
                  unchanged.TipHash() == replayB.TipHash() &&
                  beforeRoot == afterRoot,
                  label);
        };

        // Alter the account without regenerating its signature.
        Evidence tampered = participation;
        tampered.accountId = 999;

        CScript tamperedScript;
        check(MakeEvidenceScript(tampered, tamperedScript),
              "tampered evidence encoded");

        testInvalidEvidence(
            tamperedScript,
            "tampered evidence rejects branch atomically");

        // A valid signature cannot authorize an anchor
        // that does not exist on the candidate branch.
        Evidence orphaned = participation;
        orphaned.anchorHash = uint256S("ff");

        CScript orphanedScript;
        check(Sign(orphaned, participantKey) &&
              MakeEvidenceScript(orphaned, orphanedScript),
              "wrong-branch evidence signed and encoded");

        testInvalidEvidence(
            orphanedScript,
            "wrong-branch anchor rejects branch atomically");

        uint256 originalRoot;
        check(resultA.Commitment(originalRoot) &&
              originalRoot == rootA &&
              resultB.TipHash() == h2b,
              "successful branches remain independent");
    }

    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
