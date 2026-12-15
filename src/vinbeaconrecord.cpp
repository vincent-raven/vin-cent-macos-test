
#include "vinbeaconrecord.h"
#include "hash.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace {

static constexpr size_t RECORD_SIZE = 174;

bool ValidFields(const vinbeacon::CommitteeRecord& r)
{
    return !r.genesis.IsNull() &&
           r.activationHeight > 0 &&
           r.retirementHeight > r.activationHeight &&
           r.sequence > 0 &&
           r.publicKey.size() == 48;
}

void Put64(std::vector<unsigned char>& out, uint64_t n)
{
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<unsigned char>(n & 255));
        n >>= 8;
    }
}

uint64_t Read64(const std::vector<unsigned char>& in, size_t offset)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 8; ++i)
        result |= uint64_t(in[offset+i]) << (8*i);

    return result;
}

} // namespace

namespace vinbeacon {

uint256 RecordDigest(const CommitteeRecord& r)
{
    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string(
        "VIN-CENT/COMMITTEE-AUTHORIZATION/V1");
    writer << r.genesis;
    writer << r.activationHeight;
    writer << r.retirementHeight;
    writer << r.sequence;
    writer << r.publicKey;

    return writer.GetHash();
}

bool SignCommitteeRecord(CommitteeRecord& r, const CKey& issuer)
{
    r.signature.clear();

    if (!ValidFields(r) || !issuer.IsValid())
        return false;

    return issuer.SignCompact(
        RecordDigest(r), r.signature) &&
        r.signature.size() == 65;
}

bool VerifyCommitteeRecord(
    const CommitteeRecord& r,
    const uint256& trustedGenesis,
    const CPubKey& trustedIssuer)
{
    if (!ValidFields(r) ||
        r.genesis != trustedGenesis ||
        !trustedIssuer.IsFullyValid() ||
        r.signature.size() != 65)
        return false;

    CPubKey recovered;

    return recovered.RecoverCompact(
               RecordDigest(r), r.signature) &&
           recovered == trustedIssuer;
}

bool EncodeCommitteeRecord(
    const CommitteeRecord& r,
    std::vector<unsigned char>& output)
{
    output.clear();

    if (!ValidFields(r) || r.signature.size() != 65)
        return false;

    std::vector<unsigned char> result;
    result.reserve(RECORD_SIZE);

    result.insert(result.end(), {'V','I','N','K',1});

    result.insert(
        result.end(),
        r.genesis.begin(), r.genesis.end());

    Put64(result, static_cast<uint64_t>(r.activationHeight));
    Put64(result, static_cast<uint64_t>(r.retirementHeight));
    Put64(result, r.sequence);

    result.insert(
        result.end(),
        r.publicKey.begin(), r.publicKey.end());

    result.insert(
        result.end(),
        r.signature.begin(), r.signature.end());

    if (result.size() != RECORD_SIZE)
        return false;

    output.swap(result);
    return true;
}

bool DecodeCommitteeRecord(
    const std::vector<unsigned char>& input,
    CommitteeRecord& output)
{
    output = CommitteeRecord();

    if (input.size() != RECORD_SIZE ||
        input[0] != 'V' ||
        input[1] != 'I' ||
        input[2] != 'N' ||
        input[3] != 'K' ||
        input[4] != 1)
        return false;

    CommitteeRecord result;

    std::copy(
        input.begin()+5, input.begin()+37,
        result.genesis.begin());

    const uint64_t activation = Read64(input, 37);
    const uint64_t retirement = Read64(input, 45);

    if (activation > INT64_MAX ||
        retirement > INT64_MAX)
        return false;

    result.activationHeight =
        static_cast<int64_t>(activation);

    result.retirementHeight =
        static_cast<int64_t>(retirement);

    result.sequence = Read64(input, 53);

    result.publicKey.assign(
        input.begin()+61, input.begin()+109);

    result.signature.assign(
        input.begin()+109, input.end());

    if (!ValidFields(result) ||
        result.signature.size() != 65)
        return false;

    output = std::move(result);
    return true;
}

bool MakeCommitteeRecordScript(
    const CommitteeRecord& record,
    CScript& script)
{
    script.clear();

    std::vector<unsigned char> encoded;

    if (!EncodeCommitteeRecord(record, encoded))
        return false;

    script = CScript() << OP_RETURN << encoded;
    return true;
}

bool ParseCommitteeRecordScript(
    const CScript& script,
    CommitteeRecord& record)
{
    record = CommitteeRecord();

    CScript::const_iterator cursor = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> encoded;

    if (!script.GetOp(cursor, opcode) ||
        opcode != OP_RETURN ||
        !script.GetOp(cursor, opcode, encoded) ||
        opcode > OP_PUSHDATA4 ||
        cursor != script.end())
        return false;

    const CScript canonical =
        CScript() << OP_RETURN << encoded;

    if (canonical != script)
        return false;

    return DecodeCommitteeRecord(encoded, record);
}

} // namespace vinbeacon
