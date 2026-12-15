#include "vinproducerwire.h"

#include "consensus/merkle.h"
#include "hash.h"
#include "primitives/block.h"
#include "streams.h"

#include <exception>
#include <string>
#include <utility>
#include <vector>

namespace vinproducer {
namespace {

bool HasMarker(const CScript& script)
{
    if (script.size() < 2 || script[0] != OP_RETURN)
        return false;

    const unsigned char op = script[1];
    size_t offset = 0;

    if (op >= 1 && op <= 75)
        offset = 2;
    else if (op == OP_PUSHDATA1)
        offset = 3;
    else if (op == OP_PUSHDATA2)
        offset = 4;
    else if (op == OP_PUSHDATA4)
        offset = 6;
    else
        return false;

    return script.size() >= offset + 4 &&
           script[offset] == 'V' &&
           script[offset + 1] == 'I' &&
           script[offset + 2] == 'N' &&
           script[offset + 3] == 'B';
}

bool MerkleValid(const CBlock& block)
{
    if (block.vtx.empty())
        return false;

    for (const auto& tx : block.vtx)
        if (!tx)
            return false;

    bool mutated = false;
    const uint256 root = BlockMerkleRoot(block, &mutated);

    return !mutated && root == block.hashMerkleRoot;
}

void UpdateMerkle(CBlock& block)
{
    block.hashMerkleRoot = BlockMerkleRoot(block);
}

} // namespace

bool MakeProofScript(const Proof& p, CScript& script)
{
    script.clear();

    if (p.genesis.IsNull() || p.height < 1 ||
        p.parent.IsNull() || p.account == 0 ||
        p.node.IsNull() || p.candidate.IsNull() ||
        p.signature.size() != 65)
        return false;

    CDataStream stream(SER_NETWORK, 0);
    stream << uint8_t('V') << uint8_t('I')
           << uint8_t('N') << uint8_t('B')
           << uint8_t(1);
    stream << p.genesis << p.height << p.parent;
    stream << p.account << p.node << p.candidate;
    stream.write(
        reinterpret_cast<const char*>(p.signature.data()), 65);

    if (stream.size() != 202)
        return false;

    std::vector<unsigned char> bytes(
        stream.begin(), stream.end());

    script = CScript() << OP_RETURN << bytes;
    return script.size() == 205;
}

bool ParseProofScript(const CScript& script, Proof& proof)
{
    proof = Proof();

    if (script.size() != 205 ||
        script[0] != OP_RETURN)
        return false;

    auto pos = script.begin() + 1;
    opcodetype opcode;
    std::vector<unsigned char> bytes;

    if (!script.GetOp(pos, opcode, bytes) ||
        pos != script.end() ||
        opcode > OP_PUSHDATA4 ||
        bytes.size() != 202)
        return false;

    if (bytes[0] != 'V' || bytes[1] != 'I' ||
        bytes[2] != 'N' || bytes[3] != 'B' ||
        bytes[4] != 1)
        return false;

    Proof parsed;
    try {
        const std::vector<unsigned char> fields(
            bytes.begin() + 5, bytes.end());

        CDataStream stream(fields, SER_NETWORK, 0);
        stream >> parsed.genesis >> parsed.height >> parsed.parent;
        stream >> parsed.account >> parsed.node >> parsed.candidate;

        parsed.signature.resize(65);
        stream.read(
            reinterpret_cast<char*>(parsed.signature.data()), 65);

        if (!stream.empty())
            return false;
    } catch (const std::exception&) {
        return false;
    }

    CScript canonical;
    if (!MakeProofScript(parsed, canonical) ||
        canonical != script)
        return false;

    proof = std::move(parsed);
    return true;
}

bool UnsignedCandidate(
    const CBlock& block, uint256& commitment)
{
    commitment.SetNull();

    if (block.hashPrevBlock.IsNull() ||
        block.nTime == 0 || block.nBits == 0 ||
        block.vtx.empty() || !block.vtx[0] ||
        !block.vtx[0]->IsCoinBase() ||
        !MerkleValid(block))
        return false;

    // The unsigned representation must not already have VINB.
    for (const auto& tx : block.vtx) {
        for (const auto& out : tx->vout) {
            if (HasMarker(out.scriptPubKey))
                return false;
        }
    }

    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/FIXED-CANDIDATE/v1");
    writer << uint8_t(1);
    writer << block.nVersion;
    writer << block.hashPrevBlock;
    writer << block.hashMerkleRoot;
    writer << block.nTime;
    writer << block.nBits;
    writer << block.nHeight;
    writer << uint64_t(block.vtx.size());

    commitment = writer.GetHash();
    return !commitment.IsNull();
}

bool AttachProof(CBlock& block, const Proof& proof)
{
    if (block.vtx.empty() || !block.vtx[0] ||
        !MerkleValid(block))
        return false;

    uint256 expected;
    if (!UnsignedCandidate(block, expected) ||
        proof.candidate != expected ||
        proof.parent != block.hashPrevBlock ||
        proof.height != int64_t(block.nHeight))
        return false;

    CScript script;
    if (!MakeProofScript(proof, script))
        return false;

    CBlock next = block;
    CMutableTransaction coinbase(*next.vtx[0]);

    coinbase.vout.push_back(CTxOut(0, script));
    next.vtx[0] = MakeTransactionRef(std::move(coinbase));
    UpdateMerkle(next);

    if (!MerkleValid(next))
        return false;

    block = std::move(next);
    return true;
}

bool ExtractProof(
    const CBlock& block, Proof& proof,
    uint256& unsignedCommitment)
{
    proof = Proof();
    unsignedCommitment.SetNull();

    if (block.vtx.empty() || !block.vtx[0] ||
        !block.vtx[0]->IsCoinBase() ||
        !MerkleValid(block))
        return false;

    size_t matches = 0;
    Proof found;

    for (size_t t = 0; t < block.vtx.size(); ++t) {
        const auto& outputs = block.vtx[t]->vout;

        for (size_t i = 0; i < outputs.size(); ++i) {
            const auto& out = outputs[i];

            if (!HasMarker(out.scriptPubKey))
                continue;

            ++matches;

            if (matches != 1 || t != 0 ||
                i + 1 != outputs.size() ||
                out.nValue != 0 ||
                !ParseProofScript(out.scriptPubKey, found))
                return false;
        }
    }

    if (matches != 1)
        return false;

    CBlock unsignedBlock = block;
    CMutableTransaction cb(*unsignedBlock.vtx[0]);
    cb.vout.pop_back();

    if (cb.vout.empty())
        return false;

    unsignedBlock.vtx[0] =
        MakeTransactionRef(std::move(cb));
    UpdateMerkle(unsignedBlock);

    uint256 reconstructed;
    if (!UnsignedCandidate(unsignedBlock, reconstructed) ||
        reconstructed != found.candidate ||
        found.parent != block.hashPrevBlock ||
        found.height != int64_t(block.nHeight))
        return false;

    proof = std::move(found);
    unsignedCommitment = reconstructed;
    return true;
}

} // namespace vinproducer
