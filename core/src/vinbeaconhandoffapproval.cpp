
#include "vinbeaconhandoffapproval.h"

#include "blst.h"
#include "hash.h"

#include <cstddef>
#include <string>

namespace vinbeacon {

uint256 CommitteeHandoffMessage(
    const HandoffRecord& record)
{
    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string(
        "VIN-CENT/COMMITTEE-HANDOFF-APPROVAL/V1");

    writer << HandoffDigest(record);

    return writer.GetHash();
}

bool VerifyDualApprovedHandoff(
    const HandoffRecord& record,
    const uint256& trustedGenesis,
    int64_t trustedActivationHeight,
    const std::vector<unsigned char>& trustedOutgoingKey,
    const CPubKey& trustedBootstrapIssuer,
    const std::vector<unsigned char>& committeeSignature)
{
    // The bootstrap signature alone is never sufficient.
    if (!VerifyHandoffRecord(
            record,
            trustedGenesis,
            trustedActivationHeight,
            trustedOutgoingKey,
            trustedBootstrapIssuer))
        return false;

    if (trustedOutgoingKey.size() != 48 ||
        committeeSignature.size() != 96)
        return false;

    blst_p1_affine committeeKey;
    blst_p2_affine signature;

    if (blst_p1_uncompress(
            &committeeKey,
            trustedOutgoingKey.data()) != BLST_SUCCESS ||
        blst_p2_uncompress(
            &signature,
            committeeSignature.data()) != BLST_SUCCESS)
        return false;

    // Reject noncanonical representations.
    unsigned char canonicalKey[48];
    unsigned char canonicalSignature[96];

    blst_p1_affine_compress(
        canonicalKey, &committeeKey);

    blst_p2_affine_compress(
        canonicalSignature, &signature);

    for (size_t i = 0; i < 48; ++i) {
        if (canonicalKey[i] != trustedOutgoingKey[i])
            return false;
    }

    for (size_t i = 0; i < 96; ++i) {
        if (canonicalSignature[i] != committeeSignature[i])
            return false;
    }

    const uint256 message =
        CommitteeHandoffMessage(record);

    // Separate from ordinary Blocksmith beacon signatures.
    static const unsigned char dst[] =
        "VIN_CENT_COMMITTEE_HANDOFF_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    return blst_core_verify_pk_in_g1(
        &committeeKey,
        &signature,
        true,
        message.begin(),
        32,
        dst,
        sizeof(dst) - 1,
        nullptr,
        0) == BLST_SUCCESS;
}

} // namespace vinbeacon
