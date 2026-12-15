#ifndef VINCENT_VINQPID_H
#define VINCENT_VINQPID_H

#include "vinpulse.h"

#include <cstdint>
#include <map>
#include <vector>

namespace vinqpid {

// Development-only trusted issuer; never use for production networks.
bool GetRegtestIssuer(CPubKey& issuer);



// One Blocksmith entry per account, regardless of node count.
struct AccountCandidate {
    uint64_t accountId;
    uint160 nodeId;
};

class State {
public:
    // Atomic batch: failed updates leave the previous state intact.
    bool Apply(const std::vector<vinpulse::Pulse>& updates,
               const uint256& genesis,
               const CPubKey& issuer);


    // Apply authenticated VINP2 records from one block.
    // Failure leaves QPID state unchanged.
    bool ApplyBlock(const CBlock& block,
                    const uint256& genesis,
                    const CPubKey& issuer);

    // Derive one entry per qualified account with an active node.
    // Node ID is the deterministic representative, not an extra ticket.
    std::vector<AccountCandidate> EligibleAccounts(
        int64_t height,
        const std::vector<uint160>& activeIds) const;

    // Authorized accounts at the specified block height.
    // Online activity is deliberately checked separately.
    std::vector<vinpulse::Pulse> Qualified(int64_t height) const;

    // Deterministic fingerprint of the qualified set.
    uint256 Root(int64_t height) const;

    size_t RecordCount() const { return records.size(); }

private:
    std::map<std::pair<uint64_t, uint160>, vinpulse::Pulse> records;
};

} // namespace vinqpid

#endif
