#include "vinbeaconverify.h"
#include "blst.h"
#include "hash.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vinbeacon {

bool VerifyAndDeriveSeed(
    const uint256& genesis,
    const uint256& frozenRoot,
    int64_t selectionHeight,
    const std::vector<unsigned char>& trustedCommitteeKey,
    const std::vector<unsigned char>& signature,
    uint256& seed)
{
    seed.SetNull();

    if (genesis.IsNull() ||
        frozenRoot.IsNull() ||
        selectionHeight < 1 ||
        trustedCommitteeKey.size() != 48 ||
        signature.size() != 96)
        return false;

    blst_p1_affine publicKey;
    blst_p2_affine signedPoint;

    if (blst_p1_uncompress(
            &publicKey, trustedCommitteeKey.data()) != BLST_SUCCESS ||
        blst_p2_uncompress(
            &signedPoint, signature.data()) != BLST_SUCCESS)
        return false;

    // Require canonical compressed encodings.
    unsigned char canonicalKey[48];
    unsigned char canonicalSignature[96];

    blst_p1_affine_compress(canonicalKey, &publicKey);
    blst_p2_affine_compress(canonicalSignature, &signedPoint);

    for (size_t i = 0; i < 48; ++i)
        if (canonicalKey[i] != trustedCommitteeKey[i])
            return false;

    for (size_t i = 0; i < 96; ++i)
        if (canonicalSignature[i] != signature[i])
            return false;

    CHashWriter round(SER_GETHASH, 0);

    round << std::string(
        "VIN-CENT/REPLAY-BEACON-ROUND/experiment-v1");
    round << genesis;
    round << frozenRoot;
    round << selectionHeight;

    const uint256 message = round.GetHash();

    static const unsigned char dst[] =
        "VIN_CENT_BLS_TEST_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    if (blst_core_verify_pk_in_g1(
            &publicKey,
            &signedPoint,
            true,
            message.begin(),
            32,
            dst,
            sizeof(dst) - 1,
            nullptr,
            0) != BLST_SUCCESS)
        return false;

    CHashWriter selection(SER_GETHASH, 0);

    selection << std::string(
        "VIN-CENT/REPLAY-BEACON-SELECTION/experiment-v1");
    selection << genesis;
    selection << frozenRoot;
    selection << selectionHeight;

    selection.write(
        reinterpret_cast<const char*>(canonicalSignature),
        sizeof(canonicalSignature));

    seed = selection.GetHash();

    return !seed.IsNull();
}

} // namespace vinbeacon
