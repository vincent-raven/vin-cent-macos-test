
#include "vinbeaconhandoffwire.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <vector>

namespace {

constexpr size_t CERTIFICATE_SIZE = 310;

bool ValidShape(
    const vinbeacon::HandoffCertificate& c)
{
    const auto& r = c.record;

    return !r.genesis.IsNull() &&
        r.activationHeight > 1 &&
        r.sequence > 0 &&
        r.outgoingKey.size() == 48 &&
        r.incomingKey.size() == 48 &&
        r.outgoingKey != r.incomingKey &&
        r.signature.size() == 65 &&
        c.committeeSignature.size() == 96;
}

void Put64(std::vector<unsigned char>& out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<unsigned char>(value & 255));
        value >>= 8;
    }
}

uint64_t Read64(
    const std::vector<unsigned char>& bytes,
    size_t offset)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 8; ++i)
        result |= uint64_t(bytes[offset+i]) << (8*i);

    return result;
}

} // namespace

namespace vinbeacon {

bool EncodeHandoffCertificate(
    const HandoffCertificate& c,
    std::vector<unsigned char>& output)
{
    output.clear();

    if (!ValidShape(c))
        return false;

    const HandoffRecord& r = c.record;

    std::vector<unsigned char> bytes;
    bytes.reserve(CERTIFICATE_SIZE);

    bytes.insert(bytes.end(), {'V','I','N','H',1});
    bytes.insert(
        bytes.end(), r.genesis.begin(), r.genesis.end());

    Put64(bytes, static_cast<uint64_t>(r.activationHeight));
    Put64(bytes, r.sequence);

    bytes.insert(
        bytes.end(), r.outgoingKey.begin(), r.outgoingKey.end());

    bytes.insert(
        bytes.end(), r.incomingKey.begin(), r.incomingKey.end());

    bytes.insert(
        bytes.end(), r.signature.begin(), r.signature.end());

    bytes.insert(
        bytes.end(),
        c.committeeSignature.begin(),
        c.committeeSignature.end());

    if (bytes.size() != CERTIFICATE_SIZE)
        return false;

    output.swap(bytes);
    return true;
}

bool DecodeHandoffCertificate(
    const std::vector<unsigned char>& input,
    HandoffCertificate& output)
{
    output = HandoffCertificate();

    if (input.size() != CERTIFICATE_SIZE ||
        input[0] != 'V' ||
        input[1] != 'I' ||
        input[2] != 'N' ||
        input[3] != 'H' ||
        input[4] != 1)
        return false;

    HandoffCertificate result;
    HandoffRecord& r = result.record;

    std::copy(
        input.begin()+5, input.begin()+37,
        r.genesis.begin());

    const uint64_t activation = Read64(input, 37);

    if (activation >
        static_cast<uint64_t>(
            std::numeric_limits<int64_t>::max()))
        return false;

    r.activationHeight = static_cast<int64_t>(activation);
    r.sequence = Read64(input, 45);

    r.outgoingKey.assign(
        input.begin()+53, input.begin()+101);

    r.incomingKey.assign(
        input.begin()+101, input.begin()+149);

    r.signature.assign(
        input.begin()+149, input.begin()+214);

    result.committeeSignature.assign(
        input.begin()+214, input.end());

    if (!ValidShape(result))
        return false;

    output = std::move(result);
    return true;
}

bool MakeHandoffCertificateScript(
    const HandoffCertificate& certificate,
    CScript& script)
{
    script.clear();

    std::vector<unsigned char> bytes;

    if (!EncodeHandoffCertificate(certificate, bytes))
        return false;

    script = CScript() << OP_RETURN << bytes;
    return true;
}

bool ParseHandoffCertificateScript(
    const CScript& script,
    HandoffCertificate& certificate)
{
    certificate = HandoffCertificate();

    CScript::const_iterator cursor = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> bytes;

    if (!script.GetOp(cursor, opcode) ||
        opcode != OP_RETURN ||
        !script.GetOp(cursor, opcode, bytes) ||
        opcode > OP_PUSHDATA4 ||
        cursor != script.end())
        return false;

    // Reject alternate/nonminimal push encodings.
    if (script != (CScript() << OP_RETURN << bytes))
        return false;

    return DecodeHandoffCertificate(bytes, certificate);
}

} // namespace vinbeacon
