#include "vinparticipationwire.h"
#include "streams.h"

#include <exception>
#include <utility>

namespace vinparticipation {
namespace {

bool WireFieldsValid(const Evidence& e)
{
    return !e.genesis.IsNull() && e.accountId != 0 &&
           !e.nodeId.IsNull() && e.authorizationSequence != 0 &&
           !e.authorizationDigest.IsNull() && e.anchorHeight >= 0 &&
           !e.anchorHash.IsNull() && e.signature.size() == 65;
}

} // namespace

bool EncodeEvidence(const Evidence& e,
                    std::vector<unsigned char>& output)
{
    output.clear();
    if (!WireFieldsValid(e))
        return false;

    CDataStream stream(SER_NETWORK, 0);
    stream << uint8_t('V') << uint8_t('I');
    stream << uint8_t('N') << uint8_t('E') << uint8_t(1);
    stream << e.genesis << e.accountId << e.nodeId;
    stream << e.authorizationSequence << e.authorizationDigest;
    stream << e.anchorHeight << e.anchorHash;
    stream.write(reinterpret_cast<const char*>(e.signature.data()), 65);

    if (stream.size() != 210)
        return false;

    output.assign(stream.begin(), stream.end());
    return true;
}

bool DecodeEvidence(const std::vector<unsigned char>& input,
                    Evidence& evidence)
{
    evidence = Evidence();

    if (input.size() != 210 ||
        input[0] != 'V' || input[1] != 'I' ||
        input[2] != 'N' || input[3] != 'E' || input[4] != 1)
        return false;

    Evidence decoded;
    try {
        const std::vector<unsigned char> payload(
            input.begin() + 5, input.end());
        CDataStream stream(payload, SER_NETWORK, 0);
        stream >> decoded.genesis >> decoded.accountId >> decoded.nodeId;
        stream >> decoded.authorizationSequence >> decoded.authorizationDigest;
        stream >> decoded.anchorHeight >> decoded.anchorHash;
        decoded.signature.resize(65);
        stream.read(reinterpret_cast<char*>(decoded.signature.data()), 65);

        if (!stream.empty() || !WireFieldsValid(decoded))
            return false;
    } catch (const std::exception&) {
        return false;
    }

    evidence = std::move(decoded);
    return true;
}

} // namespace vinparticipation
