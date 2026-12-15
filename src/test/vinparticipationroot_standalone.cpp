#include "vinparticipationroot.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include "key.h"
#include "pubkey.h"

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
            std::cout << (ok ? "PASS: " : "FAIL: ")
                      << label << '\n';
            if (!ok)
                ++failures;
        };

        std::vector<unsigned char> secret(32, 0);
        secret.back() = 2;

        CKey issuer;
        issuer.Set(secret.begin(), secret.end(), true);

        ReplayState parent(
            uint256S("01"),
            issuer.GetPubKey(),
            5, 10
        );

        // Establish a non-genesis parent state.
        check(parent.Append(
            1, uint256S("02"), uint256S("01"), {}, {}),
            "parent replay state initialized");

        const uint256 originalTip = parent.TipHash();
        uint256 originalRoot;
        check(parent.Commitment(originalRoot),
              "parent commitment available");

        CScript commitment;
        check(MakeSetCommitmentScript(parent, commitment),
              "construct canonical VPSC script");
        check(commitment.size() == 39,
              "canonical VPSC script length");

        uint256 decoded;
        check(ParseSetCommitmentScript(commitment, decoded) &&
              decoded == originalRoot,
              "parse reconstructed root");

        auto makeBlock = [&](const CScript& script) {
            CBlock block;
            block.nVersion = 1;
            block.nTime = 1;
            block.nBits = 0x207fffff;
            block.nNonce = 2;
            block.nHeight = 2;
            block.hashPrevBlock = parent.TipHash();

            CMutableTransaction coinbase;
            coinbase.vin.resize(1);
            coinbase.vin[0].scriptSig =
                CScript() << 2 << OP_0;
            coinbase.vout.emplace_back(
                100, CScript() << OP_TRUE);
            coinbase.vout.emplace_back(0, script);

            block.vtx.push_back(
                MakeTransactionRef(coinbase));
            block.hashMerkleRoot = BlockMerkleRoot(block);
            return block;
        };

        auto correct = makeBlock(commitment);

        check(CheckBlockSetCommitment(parent, correct),
              "correct block commitment accepted");

        auto reject = [&](const CBlock& block,
                          const char* label) {
            check(!CheckBlockSetCommitment(parent, block),
                  label);
        };

        auto wrongParent = correct;
        wrongParent.hashPrevBlock = uint256S("03");
        reject(wrongParent, "wrong parent rejected");

        auto missing = correct;
        {
            CMutableTransaction cb(*missing.vtx[0]);
            cb.vout.pop_back();
            missing.vtx[0] = MakeTransactionRef(cb);
        }
        reject(missing, "missing commitment rejected");

        auto duplicate = correct;
        {
            CMutableTransaction cb(*duplicate.vtx[0]);
            cb.vout.emplace_back(0, commitment);
            duplicate.vtx[0] = MakeTransactionRef(cb);
        }
        reject(duplicate, "duplicate commitment rejected");

        auto nonzero = correct;
        {
            CMutableTransaction cb(*nonzero.vtx[0]);
            cb.vout.back().nValue = 1;
            nonzero.vtx[0] = MakeTransactionRef(cb);
        }
        reject(nonzero, "nonzero commitment rejected");

        auto wrongRoot = correct;
        {
            CScript corrupted = commitment;
            corrupted.back() ^= 1;
            CMutableTransaction cb(*wrongRoot.vtx[0]);
            cb.vout.back().scriptPubKey = corrupted;
            wrongRoot.vtx[0] = MakeTransactionRef(cb);
        }
        reject(wrongRoot, "wrong root rejected");

        auto wrongVersion = correct;
        {
            CScript corrupted = commitment;
            corrupted[6] = 2;
            CMutableTransaction cb(*wrongVersion.vtx[0]);
            cb.vout.back().scriptPubKey = corrupted;
            wrongVersion.vtx[0] = MakeTransactionRef(cb);
        }
        reject(wrongVersion, "wrong VPSC version rejected");

        auto misplaced = correct;
        {
            CMutableTransaction cb(*misplaced.vtx[0]);
            cb.vout.pop_back();
            misplaced.vtx[0] = MakeTransactionRef(cb);

            CMutableTransaction tx;
            tx.vout.emplace_back(0, commitment);
            misplaced.vtx.push_back(MakeTransactionRef(tx));
        }
        reject(misplaced, "non-coinbase VPSC rejected");

        // Nonminimal PUSHDATA1 carrying the same VPSC payload.
        CScript noncanonical;
        noncanonical << OP_RETURN;
        noncanonical.push_back(OP_PUSHDATA1);
        noncanonical.push_back(37);
        noncanonical.insert(
            noncanonical.end(),
            commitment.begin() + 2,
            commitment.end());

        uint256 ignored;
        check(!ParseSetCommitmentScript(noncanonical, ignored),
              "noncanonical direct parsing rejected");
        reject(makeBlock(noncanonical),
               "noncanonical VPSC block rejected");

        // A reserved marker embedded in a second push should
        // not silently bypass reserved-record handling.
        CScript hidden;
        hidden << OP_RETURN;
        hidden << std::vector<unsigned char>{'x'};
        hidden << std::vector<unsigned char>{
            'V','P','S','C',1
        };

        reject(makeBlock(hidden),
               "hidden reserved marker rejected");

        // A valid commitment must not hide a second malformed
        // reserved commitment elsewhere in the same block.
        auto hiddenAlongsideValid = correct;
        {
            CMutableTransaction cb(*hiddenAlongsideValid.vtx[0]);
            cb.vout.emplace_back(0, hidden);
            hiddenAlongsideValid.vtx[0] =
                MakeTransactionRef(cb);
        }
        reject(hiddenAlongsideValid,
               "hidden marker beside valid commitment rejected");

        // VIN_VPSC_TRUNCATED_PUSH_TEST_V1
        // PUSHDATA1 declares 37 bytes but contains only a
        // truncated reserved VPSC record.
        CScript truncated;
        truncated << OP_RETURN;
        truncated.push_back(OP_PUSHDATA1);
        truncated.push_back(37);
        const std::vector<unsigned char> truncatedPayload = {
            'V','P','S','C',1,0,0,0
        };
        truncated.insert(
            truncated.end(),
            truncatedPayload.begin(),
            truncatedPayload.end());

        uint256 unused;
        check(!ParseSetCommitmentScript(truncated, unused),
              "truncated VPSC direct parsing rejected");

        // The malformed record must also be rejected when
        // the block already carries a valid commitment.
        auto truncatedAlongsideValid = correct;
        {
            CMutableTransaction cb(*truncatedAlongsideValid.vtx[0]);
            cb.vout.emplace_back(0, truncated);
            truncatedAlongsideValid.vtx[0] =
                MakeTransactionRef(cb);
        }

        reject(truncatedAlongsideValid,
               "truncated VPSC beside valid commitment rejected");

        // A valid first push must not conceal a subsequent
        // truncated reserved VPSC push.
        CScript truncatedLater;
        truncatedLater << OP_RETURN;
        truncatedLater << std::vector<unsigned char>{'x'};
        truncatedLater.push_back(OP_PUSHDATA1);
        truncatedLater.push_back(37);
        truncatedLater.insert(
            truncatedLater.end(),
            truncatedPayload.begin(),
            truncatedPayload.end());

        auto truncatedLaterBlock = correct;
        {
            CMutableTransaction cb(*truncatedLaterBlock.vtx[0]);
            cb.vout.emplace_back(0, truncatedLater);
            truncatedLaterBlock.vtx[0] =
                MakeTransactionRef(cb);
        }

        reject(truncatedLaterBlock,
               "later truncated VPSC beside valid commitment rejected");



        // Unrelated OP_RETURN records are still permitted.
        auto unrelated = correct;
        {
            CMutableTransaction cb(*unrelated.vtx[0]);
            cb.vout.emplace_back(
                0, CScript() << OP_RETURN <<
                std::vector<unsigned char>{'N','O','T','E'});
            unrelated.vtx[0] = MakeTransactionRef(cb);
        }
        check(CheckBlockSetCommitment(parent, unrelated),
              "unrelated OP_RETURN permitted");

        uint256 finalRoot;
        check(parent.TipHash() == originalTip &&
              parent.Commitment(finalRoot) &&
              finalRoot == originalRoot,
              "all checks preserve replay state");
    }

    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
