#include "vinsnapshot.h"

#include "hash.h"
#include "streams.h"

#include <cstring>
#include <set>
#include <string>

namespace vinsnapshot {

uint256 Digest(const Snapshot& s)
{
    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string("VIN-CENT/VINS1");
    writer << uint8_t(1);
    writer << s.genesis;
    writer << s.sequence;
    writer << s.issued;
    writer << s.expires;
    writer << uint64_t(s.eligible.size());

    for (const Entry& e : s.eligible) {
        writer << e.accountId;
        writer << e.nodeId;
    }

    return writer.GetHash();
}

bool Verify(const Snapshot& s,
            const uint256& expectedGenesis,
            const CPubKey& trustedIssuer)
{
    if (expectedGenesis.IsNull() ||
        s.genesis != expectedGenesis ||
        s.sequence == 0 ||
        s.issued <= 0 ||
        s.expires <= s.issued ||
        s.signature.size() != 65 ||
        !trustedIssuer.IsFullyValid())
        return false;

    std::set<uint64_t> accounts;
    std::set<uint160> nodes;

    for (const Entry& e : s.eligible) {
        if (e.accountId == 0 ||
            e.nodeId.IsNull() ||
            !accounts.insert(e.accountId).second ||
            !nodes.insert(e.nodeId).second)
            return false;
    }

    CPubKey recovered;

    return recovered.RecoverCompact(Digest(s), s.signature)
        && recovered == trustedIssuer;
}

bool AuthorizesAt(const Snapshot& s,
                  uint64_t accountId,
                  const uint160& nodeId,
                  int64_t slotTime)
{
    if (accountId == 0 || nodeId.IsNull() ||
        slotTime < s.issued || slotTime >= s.expires)
        return false;

    for (const Entry& e : s.eligible) {
        if (e.accountId == accountId && e.nodeId == nodeId)
            return true;
    }

    return false;
}

bool VerifyAuthorization(const Snapshot& snapshot,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t accountId,
                         const uint160& nodeId,
                         int64_t slotTime)
{
    return Verify(snapshot, expectedGenesis, trustedIssuer) &&
           AuthorizesAt(snapshot, accountId, nodeId, slotTime);
}

bool VerifyAuthorizationAtSequence(
    const Snapshot& snapshot,
    const uint256& expectedGenesis,
    const CPubKey& trustedIssuer,
    uint64_t expectedSequence,
    uint64_t accountId,
    const uint160& nodeId,
    int64_t slotTime)
{
    if (expectedSequence == 0 ||
        snapshot.sequence != expectedSequence)
        return false;

    return VerifyAuthorization(snapshot, expectedGenesis,
                               trustedIssuer, accountId,
                               nodeId, slotTime);
}

CScript MakeCommitment(const Snapshot& snapshot)
{
    const uint256 digest = Digest(snapshot);

    std::vector<unsigned char> data;
    data.reserve(44);

    data.insert(data.end(), {'V', 'I', 'N', 'S'});

    for (unsigned int i = 0; i < 8; ++i)
        data.push_back(
            (unsigned char)((snapshot.sequence >> (8 * i)) & 0xff));

    data.insert(data.end(), digest.begin(), digest.end());

    return CScript() << OP_RETURN << data;
}

bool ParseCommitment(const CScript& script,
                     uint64_t& sequence,
                     uint256& digest)
{
    sequence = 0;
    digest.SetNull();

    if (script.empty() || script[0] != OP_RETURN)
        return false;

    CScript::const_iterator pc = script.begin() + 1;
    std::vector<unsigned char> data;
    opcodetype opcode;

    if (!script.GetOp(pc, opcode, data) ||
        pc != script.end() ||
        opcode > OP_PUSHDATA4 ||
        data.size() != 44 ||
        data[0] != 'V' ||
        data[1] != 'I' ||
        data[2] != 'N' ||
        data[3] != 'S')
        return false;

    uint64_t parsedSequence = 0;
    for (unsigned int i = 0; i < 8; ++i)
        parsedSequence |= (uint64_t)data[4 + i] << (8 * i);

    if (parsedSequence == 0)
        return false;

    uint256 parsedDigest;
    memcpy(parsedDigest.begin(), data.data() + 12, 32);

    sequence = parsedSequence;
    digest = parsedDigest;
    return true;
}

} // namespace vinsnapshot
