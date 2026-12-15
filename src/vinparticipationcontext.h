#ifndef VINCENT_VINPARTICIPATIONCONTEXT_H
#define VINCENT_VINPARTICIPATIONCONTEXT_H

#include "vinparticipation.h"
#include "vinqpid.h"

namespace vinparticipation {

// Isolated contextual check; no connection to block validation.
//
// Caller must supply:
// - QPID reconstructed through the inclusion block's parent;
// - the hash at evidence.anchorHeight from that parent's ancestry.
//
// These inputs must come from accepted branch data, never a
// producer-supplied list or the local VINHB cache.
//
// This function does not record evidence or prove set completeness.
bool VerifyAdmission(
    const Evidence& evidence,
    const uint256& expectedGenesis,
    const uint256& expectedAncestorHash,
    int64_t inclusionHeight,
    int64_t maxAnchorAge,
    const vinqpid::State& parentQpid);

} // namespace vinparticipation

#endif
