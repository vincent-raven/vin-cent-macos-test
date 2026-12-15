#ifndef VINCENT_VINPARTICIPATIONROOT_H
#define VINCENT_VINPARTICIPATIONROOT_H

#include "vinparticipationstate.h"
#include "script/script.h"

class CBlock;

namespace vinparticipation {

// VIN_BLOCK_SET_ROOT_V1
// Canonical OP_RETURN push:
// "VPSC" + version 1 + reconstructed 32-byte set root.
//
// Reuse ReplayState::Commitment().
// Do not introduce a second eligibility calculation.

bool MakeSetCommitmentScript(
    const ReplayState& parent,
    CScript& script);

// Structural and canonical parsing only.
bool ParseSetCommitmentScript(
    const CScript& script,
    uint256& root);

// Isolated prototype checker.
//
// Require:
// - the block extends parent.TipHash();
// - exactly one recognized commitment;
// - commitment in the first coinbase transaction;
// - zero-valued commitment output;
// - canonical serialization;
// - root equals parent.Commitment().
//
// Scan all transaction outputs to reject misplaced,
// duplicate, and malformed reserved commitments.
//
// Does not validate full blocks, PoW, transactions,
// payouts, or consensus eligibility.
// Does not modify parent state.

bool CheckBlockSetCommitment(
    const ReplayState& parent,
    const CBlock& block);

} // namespace vinparticipation

#endif
