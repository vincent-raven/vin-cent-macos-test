#ifndef VINCENT_VINPARTICIPATIONBLOCK_H
#define VINCENT_VINPARTICIPATIONBLOCK_H

#include "vinparticipationstate.h"

class CBlock;

namespace vinparticipation {

// Isolated adapter; no consensus hooks.
//
// acceptedBlockHash and height must come from an independently
// validated branch. This function does not validate proof of work,
// transactions, payouts, or the supplied block's acceptance.
//
// Verify the header hash, transaction Merkle root and absence of
// Merkle mutation before extracting every VINP2 and VINE record.
// Append atomically using the existing parent-state admission rules.
bool AppendAcceptedBlock(
    ReplayState& state,
    int64_t height,
    const CBlock& block,
    const uint256& acceptedBlockHash);

} // namespace vinparticipation

#endif
