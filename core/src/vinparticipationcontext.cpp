#include "vinparticipationcontext.h"

namespace vinparticipation {

bool VerifyAdmission(
    const Evidence& evidence,
    const uint256& expectedGenesis,
    const uint256& expectedAncestorHash,
    int64_t inclusionHeight,
    int64_t maxAnchorAge,
    const vinqpid::State& parentQpid)
{
    if (inclusionHeight < 1 || maxAnchorAge < 1)
        return false;

    if (!VerifySignature(evidence, expectedGenesis))
        return false;

    // Evidence cannot anchor to its own inclusion block or the future.
    if (evidence.anchorHeight >= inclusionHeight)
        return false;

    // Signature verification already rejects negative anchor heights.
    // With 0 <= anchorHeight < inclusionHeight, subtraction is safe.
    if (inclusionHeight - evidence.anchorHeight > maxAnchorAge)
        return false;

    if (expectedAncestorHash.IsNull() ||
        evidence.anchorHash != expectedAncestorHash)
        return false;

    // The supplied state must be reconstructed through the parent.
    // Require the current credential to authorize this inclusion height.
    for (const auto& credential :
         parentQpid.Qualified(inclusionHeight)) {
        if (credential.accountId != evidence.accountId ||
            credential.nodeId != evidence.nodeId)
            continue;

        return credential.sequence == evidence.authorizationSequence &&
               vinpulse::Digest(credential) ==
                   evidence.authorizationDigest;
    }

    return false;
}

} // namespace vinparticipation
