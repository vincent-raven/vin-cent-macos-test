#include "vinpulse.h"
#include <algorithm>
#include "primitives/block.h"

#include "hash.h"
#include "streams.h"

#include <limits>
#include <cstring>
#include <cstdint>
#include <set>

namespace vinpulse {

bool ExtractBlockRegistrations(
    const CBlock& block,
    std::vector<Pulse>& updates)
{
    updates.clear();

    std::vector<Pulse> result;

    for (const auto& tx : block.vtx) {
        for (const auto& out : tx->vout) {
            const CScript& script = out.scriptPubKey;

            if (script.empty() || script[0] != OP_RETURN)
                continue;

            // Reserve the VIN2 marker throughout OP_RETURN scripts.
            // Malformed pushes and alternate opcode layouts cannot
            // hide a registration from canonical validation.
            static const unsigned char marker[] = {
                'V', 'I', 'N', '2'
            };

            const auto found = std::search(
                script.begin(), script.end(),
                marker, marker + sizeof(marker));

            if (found == script.end())
                continue;

            Pulse pulse;
            if (!ParseRegistrationScript(script, pulse))
                return false;

            result.push_back(pulse);
        }
    }

    updates.swap(result);
    return true;
}



uint256 Digest(const Pulse& p)
{
    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string("VIN-CENT/VINP2");
    writer << uint8_t(2);
    writer << p.genesis;
    writer << p.accountId;
    writer << p.nodeId;
    writer << uint8_t(p.enabled ? 1 : 0);
    writer << p.startHeight;
    writer << p.endHeight;
    writer << p.sequence;

    return writer.GetHash();
}

bool Verify(const Pulse& p,
            const uint256& expectedGenesis,
            const CPubKey& trustedIssuer)
{
    if (expectedGenesis.IsNull() ||
        p.genesis != expectedGenesis ||
        p.accountId == 0 ||
        p.nodeId.IsNull() ||
        p.startHeight <= 0 ||
        p.endHeight <= p.startHeight ||

        p.signature.size() != 65 ||
        !trustedIssuer.IsFullyValid())
        return false;

    CPubKey recovered;
    if (!recovered.RecoverCompact(Digest(p), p.signature))
        return false;

    return recovered == trustedIssuer;
}

bool AuthorizesAt(const Pulse& p, int64_t blockHeight)
{
    if (!p.enabled)
        return false;

    return blockHeight >= p.startHeight &&
           blockHeight < p.endHeight;
}


bool VerifyAuthorization(const Pulse& pulse,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t expectedAccount,
                         const uint160& expectedNode,
                         int64_t blockHeight)
{
    if (expectedAccount == 0 ||
        expectedNode.IsNull() ||
        pulse.accountId != expectedAccount ||
        pulse.nodeId != expectedNode)
        return false;

    return Verify(pulse, expectedGenesis, trustedIssuer) &&
           AuthorizesAt(pulse, blockHeight);
}


bool AuthorizesHistoryAt(const std::vector<Pulse>& history,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t expectedAccount,
                         const uint160& expectedNode,
                         int64_t blockHeight)
{
    const Pulse* latest = nullptr;

    for (const Pulse& pulse : history) {
        if (pulse.accountId != expectedAccount ||
            pulse.nodeId != expectedNode ||
            pulse.startHeight > blockHeight ||
            !Verify(pulse, expectedGenesis, trustedIssuer))
            continue;

        if (!latest ||
            pulse.sequence > latest->sequence ||
            (pulse.sequence == latest->sequence &&
             pulse.startHeight > latest->startHeight)) {
            latest = &pulse;
        } else if (pulse.sequence == latest->sequence &&
                   pulse.startHeight == latest->startHeight &&
                   Digest(pulse) != Digest(*latest)) {
            // Conflicting issuer statements cannot grant eligibility.
            return false;
        }
    }

    return latest &&
           VerifyAuthorization(*latest, expectedGenesis,
                               trustedIssuer, expectedAccount,
                               expectedNode, blockHeight);
}

bool VerifyParticipantSet(const std::vector<uint160>& committedIds,
                          const std::vector<Pulse>& proofs,
                          const uint256& expectedGenesis,
                          const CPubKey& trustedIssuer,
                          int64_t blockHeight)
{
    if (committedIds.empty() ||
        committedIds.size() != proofs.size() ||
        committedIds.size() > 1024)
        return false;

    std::set<uint160> expected(committedIds.begin(), committedIds.end());
    if (expected.size() != committedIds.size())
        return false;

    std::set<uint160> usedNodes;
    std::set<uint64_t> usedAccounts;

    for (const Pulse& proof : proofs) {
        if (!expected.count(proof.nodeId) ||
            !usedNodes.insert(proof.nodeId).second ||
            !usedAccounts.insert(proof.accountId).second)
            return false;

        if (!VerifyAuthorization(proof, expectedGenesis,
                                 trustedIssuer, proof.accountId,
                                 proof.nodeId, blockHeight))
            return false;
    }

    return usedNodes.size() == expected.size();
}


namespace {
static const size_t PROOF_SIZE = 155;

void Write64(std::vector<unsigned char>& out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out.push_back((unsigned char)(value >> (8 * i)));
}

uint64_t Read64(const unsigned char* data)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= uint64_t(data[i]) << (8 * i);
    return value;
}
}

bool EncodeProof(const Pulse& p, std::vector<unsigned char>& out)
{
    out.clear();

    if (p.genesis.IsNull() || p.accountId == 0 ||
        p.nodeId.IsNull() || p.startHeight <= 0 ||
        p.endHeight <= p.startHeight ||
        p.sequence == 0 || p.signature.size() != 65)
        return false;

    out.reserve(PROOF_SIZE);
    out.insert(out.end(), {'V', 'I', 'N', '2', 1});
    out.insert(out.end(), p.genesis.begin(), p.genesis.end());
    Write64(out, p.accountId);
    out.insert(out.end(), p.nodeId.begin(), p.nodeId.end());
    out.push_back(p.enabled ? 1 : 0);
    Write64(out, uint64_t(p.startHeight));
    Write64(out, uint64_t(p.endHeight));
    Write64(out, p.sequence);
    out.insert(out.end(), p.signature.begin(), p.signature.end());

    return out.size() == PROOF_SIZE;
}

bool DecodeProof(const std::vector<unsigned char>& in, Pulse& out)
{
    if (in.size() != PROOF_SIZE ||
        in[0] != 'V' || in[1] != 'I' ||
        in[2] != 'N' || in[3] != '2' || in[4] != 1 ||
        in[65] > 1)
        return false;

    const uint64_t start = Read64(in.data() + 66);
    const uint64_t end = Read64(in.data() + 74);

    if (start == 0 || start > INT64_MAX ||
        end > INT64_MAX || end <= start)
        return false;

    Pulse p;
    memcpy(p.genesis.begin(), in.data() + 5, 32);
    p.accountId = Read64(in.data() + 37);
    memcpy(p.nodeId.begin(), in.data() + 45, 20);
    p.enabled = in[65] == 1;
    p.startHeight = int64_t(start);
    p.endHeight = int64_t(end);
    p.sequence = Read64(in.data() + 82);
    p.signature.assign(in.begin() + 90, in.end());

    if (p.genesis.IsNull() || p.accountId == 0 ||
        p.nodeId.IsNull() || p.sequence == 0)
        return false;

    out = p;
    return true;
}


bool MakeRegistrationScript(const Pulse& pulse, CScript& script)
{
    std::vector<unsigned char> proof;

    if (!EncodeProof(pulse, proof))
        return false;

    script = CScript() << OP_RETURN << proof;
    return script.size() == 158;
}

bool ParseRegistrationScript(const CScript& script, Pulse& pulse)
{
    if (script.size() != 158 ||
        script.empty() ||
        script[0] != OP_RETURN)
        return false;

    CScript::const_iterator pc = script.begin() + 1;
    std::vector<unsigned char> data;
    opcodetype opcode;

    if (!script.GetOp(pc, opcode, data) ||
        pc != script.end() ||
        opcode > OP_PUSHDATA4)
        return false;

    Pulse decoded;
    if (!DecodeProof(data, decoded))
        return false;

    // Require exactly the canonical representation.
    CScript canonical;
    if (!MakeRegistrationScript(decoded, canonical) ||
        canonical != script)
        return false;

    pulse = decoded;
    return true;
}

} // namespace vinpulse
