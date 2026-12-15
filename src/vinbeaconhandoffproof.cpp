
#include "vinbeaconhandoffproof.h"
#include "hash.h"

#include <string>

namespace vinbeacon {

namespace {

bool ValidFields(const HandoffRecord& record)
{
    return !record.genesis.IsNull() &&
           record.activationHeight > 1 &&
           record.sequence > 0 &&
           record.outgoingKey.size() == 48 &&
           record.incomingKey.size() == 48 &&
           record.outgoingKey != record.incomingKey;
}

} // namespace

uint256 HandoffDigest(const HandoffRecord& record)
{
    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string(
        "VIN-CENT/COMMITTEE-HANDOFF/V1");
    writer << record.genesis;
    writer << record.activationHeight;
    writer << record.sequence;
    writer << record.outgoingKey;
    writer << record.incomingKey;

    return writer.GetHash();
}

bool SignHandoffRecord(
    HandoffRecord& record,
    const CKey& bootstrapIssuer)
{
    record.signature.clear();

    if (!ValidFields(record) || !bootstrapIssuer.IsValid())
        return false;

    return bootstrapIssuer.SignCompact(
               HandoffDigest(record),
               record.signature) &&
           record.signature.size() == 65;
}

bool VerifyHandoffRecord(
    const HandoffRecord& record,
    const uint256& trustedGenesis,
    int64_t trustedActivationHeight,
    const std::vector<unsigned char>& trustedOutgoingKey,
    const CPubKey& trustedBootstrapIssuer)
{
    if (!ValidFields(record) ||
        record.genesis != trustedGenesis ||
        record.activationHeight != trustedActivationHeight ||
        record.outgoingKey != trustedOutgoingKey ||
        !trustedBootstrapIssuer.IsFullyValid() ||
        record.signature.size() != 65)
        return false;

    CPubKey recovered;

    return recovered.RecoverCompact(
               HandoffDigest(record),
               record.signature) &&
           recovered == trustedBootstrapIssuer;
}

} // namespace vinbeacon
