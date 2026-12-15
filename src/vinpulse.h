#ifndef VINCENT_VINPULSE_H
#define VINCENT_VINPULSE_H

#include <cstdint>
#include <vector>

#include "pubkey.h"
#include "script/script.h"
#include "uint256.h"

class CBlock;

namespace vinpulse {

struct Pulse;

// Extract canonical VINP2 records from actual block transactions.
// Signature and state authorization are checked separately by QPID.
bool ExtractBlockRegistrations(
    const CBlock& block,
    std::vector<Pulse>& updates);





struct Pulse {
    uint256 genesis;
    uint64_t accountId = 0;
    uint160 nodeId;
    bool enabled = false;
    int64_t startHeight = 0;
    int64_t endHeight = 0;
    uint64_t sequence = 0;
    std::vector<unsigned char> signature;
};

uint256 Digest(const Pulse& pulse);

bool Verify(const Pulse& pulse,
            const uint256& expectedGenesis,
            const CPubKey& trustedIssuer);

bool AuthorizesAt(const Pulse& pulse, int64_t blockHeight);

// Combined authorization check. Never use timing alone for lottery entry.
bool VerifyAuthorization(const Pulse& pulse,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t expectedAccount,
                         const uint160& expectedNode,
                         int64_t blockHeight);



// Select authorization from authenticated pulse history.
// All relevant signed records must be supplied by the caller.
bool AuthorizesHistoryAt(const std::vector<Pulse>& history,
                         const uint256& expectedGenesis,
                         const CPubKey& trustedIssuer,
                         uint64_t expectedAccount,
                         const uint160& expectedNode,
                         int64_t blockHeight);

// Verify one signed ON credential for every committed lottery node.
// Reject duplicate meCo accounts, duplicate nodes and extra proofs.
bool VerifyParticipantSet(const std::vector<uint160>& committedIds,
                          const std::vector<Pulse>& proofs,
                          const uint256& expectedGenesis,
                          const CPubKey& trustedIssuer,
                          int64_t blockHeight);

// Fixed-format VINP2 wire proof (155 bytes).
// Decoding never implies authorization; call VerifyAuthorization.
bool EncodeProof(const Pulse& pulse,
                 std::vector<unsigned char>& output);
bool DecodeProof(const std::vector<unsigned char>& input,
                 Pulse& output);


// VINP2 registration script: OP_RETURN + canonical proof push.
// Parsing does not establish authorization.
bool MakeRegistrationScript(const Pulse& pulse, CScript& script);
bool ParseRegistrationScript(const CScript& script, Pulse& pulse);

} // namespace vinpulse

#endif
