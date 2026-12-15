#ifndef VINCENT_VINPRODUCERWIRE_H
#define VINCENT_VINPRODUCERWIRE_H

#include "vinproducerproof.h"
#include "script/script.h"

class CBlock;

namespace vinproducer {

// VIN_BLOCK_PRODUCER_WIRE_V1
// Isolated prototype. No consensus, wallet or relay hooks.
// The 202-byte payload uses VINB + version 1.
// The canonical OP_RETURN script is 205 bytes.

bool MakeProofScript(const Proof& proof, CScript& script);
bool ParseProofScript(const CScript& script, Proof& proof);

// Commitment over a block WITHOUT a producer-proof output.
// Explicitly excludes nonce, nonce64 and mix_hash.
// Rejects inconsistent Merkle roots and recognized VINB outputs.
bool UnsignedCandidate(
    const CBlock& block, uint256& commitment);

// Attach one proof as the final zero-value coinbase output.
// On failure, the original block is unchanged.
bool AttachProof(CBlock& block, const Proof& proof);

// Requires exactly one canonical proof, final in coinbase.
// Reconstructs the unsigned commitment independently.
// Signature, QPID and account membership are separate checks.
bool ExtractProof(
    const CBlock& block, Proof& proof,
    uint256& unsignedCommitment);

} // namespace vinproducer

#endif
