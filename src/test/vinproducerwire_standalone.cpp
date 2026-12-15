#include "vinproducerwire.h"
#include "vinproducerproof.h"

#include "consensus/merkle.h"
#include "hash.h"
#include "key.h"
#include "primitives/block.h"
#include "random.h"
#include "script/standard.h"

#include <iostream>
#include <utility>

static uint160 NodeId(const CPubKey& key)
{
    return Hash160(
        GetScriptForDestination(CKeyID(key.GetID())));
}

static void UpdateMerkle(CBlock& b)
{
    b.hashMerkleRoot = BlockMerkleRoot(b);
}

static CBlock Example()
{
    CBlock b;
    b.nVersion = 4;
    b.hashPrevBlock = uint256S("1234");
    b.nTime = 1700000000;
    b.nBits = 0x207fffff;
    b.nHeight = 100;
    b.nNonce = 1;
    b.nNonce64 = 2;
    b.mix_hash = uint256S("55");

    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << 100 << OP_0;
    cb.vout.emplace_back(
        5000000000, CScript() << OP_TRUE);

    b.vtx.push_back(MakeTransactionRef(std::move(cb)));
    UpdateMerkle(b);
    return b;
}

int main()
{
    RandomInit();
    ECC_Start();
    int failures = 0;

    {
        ECCVerifyHandle handle;
        auto check = [&](bool ok, const char* name) {
            std::cout << (ok ? "PASS: " : "FAIL: ")
                      << name << '\n';
            if (!ok) ++failures;
        };

        CBlock unsignedBlock = Example();
        uint256 root;
        check(vinproducer::UnsignedCandidate(unsignedBlock, root),
              "unsigned candidate calculated");

        CKey key;
        key.MakeNewKey(true);
        vinproducer::Proof p;
        p.genesis = uint256S("abcd");
        p.height = 100;
        p.parent = unsignedBlock.hashPrevBlock;
        p.account = 100;
        p.node = NodeId(key.GetPubKey());
        p.candidate = root;

        check(vinproducer::Sign(p, key),
              "producer proof signed");

        CScript script;
        check(vinproducer::MakeProofScript(p, script) &&
              script.size() == 205,
              "canonical producer script encoded");

        vinproducer::Proof decoded;
        check(vinproducer::ParseProofScript(script, decoded) &&
              vinproducer::Verify(
                  decoded, p.genesis, p.height,
                  p.parent, p.candidate),
              "canonical proof parsed and verified");

        CBlock signedBlock = unsignedBlock;
        check(vinproducer::AttachProof(signedBlock, p),
              "producer proof attached to coinbase");

        uint256 recovered;
        vinproducer::Proof extracted;
        check(vinproducer::ExtractProof(
                  signedBlock, extracted, recovered) &&
              recovered == root &&
              vinproducer::Verify(
                  extracted, p.genesis, p.height,
                  p.parent, recovered),
              "unsigned candidate independently reconstructed");

        CBlock changed = signedBlock;
        ++changed.nNonce;
        ++changed.nNonce64;
        changed.mix_hash = uint256S("9999");
        check(vinproducer::ExtractProof(
                  changed, extracted, recovered) &&
              recovered == root,
              "nonce changes preserve producer commitment");

        // VIN_HASH_VARIATION_REGRESSION_V1:
        // A single signed candidate may have multiple block hashes.
        // This is not a full-block consensus-acceptance test.
        check(signedBlock.GetHash() != changed.GetHash(),
              "nonce variations produce different block hashes");

        check(vinproducer::Verify(
                  extracted, p.genesis, p.height,
                  p.parent, recovered),
              "original VINB signature still verifies");

        check(extracted.signature == p.signature,
              "same producer signature reused across hashes");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            ++cb.vout[0].nValue;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "modified reward amount rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout[0].scriptPubKey = CScript() << OP_FALSE;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "modified reward destination rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.push_back(CTxOut(0, script));
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "duplicate producer proofs rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            std::swap(cb.vout[0], cb.vout[1]);
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "misplaced producer proof rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.back().nValue = 1;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "nonzero proof output rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.back().scriptPubKey[2] = 201;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "malformed reserved proof rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.back().scriptPubKey[3] = 'X';
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "incorrect record marker rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.back().scriptPubKey[7] ^= 1;
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "tampered proof rejected");

        changed = signedBlock;
        {
            CMutableTransaction cb(*changed.vtx[0]);
            cb.vout.pop_back();
            changed.vtx[0] = MakeTransactionRef(std::move(cb));
            UpdateMerkle(changed);
        }
        check(!vinproducer::ExtractProof(
                  changed, extracted, recovered),
              "missing proof rejected");

        changed = unsignedBlock;
        check(!vinproducer::AttachProof(changed, p) == false,
              "valid proof attaches to unsigned block");

        changed = unsignedBlock;
        vinproducer::Proof wrong = p;
        wrong.candidate = uint256S("9999");
        check(!vinproducer::AttachProof(changed, wrong) &&
              changed.hashMerkleRoot == unsignedBlock.hashMerkleRoot,
              "wrong candidate fails without modifying block");

        changed = unsignedBlock;
        wrong = p;
        wrong.parent = uint256S("9999");
        check(!vinproducer::AttachProof(changed, wrong) &&
              changed.hashMerkleRoot == unsignedBlock.hashMerkleRoot,
              "wrong parent fails without modifying block");

        changed = unsignedBlock;
        wrong = p;
        wrong.height = 101;
        check(!vinproducer::AttachProof(changed, wrong) &&
              changed.hashMerkleRoot == unsignedBlock.hashMerkleRoot,
              "wrong height fails without modifying block");
    }

    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
