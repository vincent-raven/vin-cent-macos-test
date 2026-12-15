#ifndef VINCENT_VINSELECTION_H
#define VINCENT_VINSELECTION_H

#include "vinpulse.h"
#include "vinqpid.h"

#include <vector>

namespace vinselection {

// Inputs must come from authenticated, previously accepted
// consensus records, not from a proposing node's local cache.
bool BuildEligibleSet(
    const std::vector<vinpulse::Pulse>& records,
    const std::vector<uint160>& activeIds,
    const uint256& genesis,
    const CPubKey& issuer,
    int64_t blockHeight,
    std::vector<uint160>& eligible);

// Verify that a block commits to precisely the expected set.
bool MatchesCommittedSet(
    const std::vector<uint160>& committed,
    const std::vector<uint160>& expected);


// Select distinct qualifying accounts, not individual nodes.
// Node assignment happens after account selection.
std::vector<uint64_t> SelectAccounts(
    const std::vector<uint64_t>& accountIds,
    const uint256& seed,
    int winnerCount);


// Assign one active, authorized node after the account is selected.
// Candidate node IDs must come from verified QPID and activity state.
bool AssignBlocksmithNode(
    uint64_t accountId,
    const std::vector<uint160>& eligibleNodes,
    const uint256& seed,
    uint160& assignedNode);


// One selected account, assigned to one active authorized node.
struct Blocksmith {
    uint64_t accountId;
    uint160 nodeId;
};

// QPID and activity records must already be consensus-authenticated.
// This function does not establish their completeness.
bool SelectBlocksmiths(
    const vinqpid::State& qpid,
    const std::vector<uint160>& activeIds,
    int64_t blockHeight,
    const uint256& seed,
    int winnerCount,
    std::vector<Blocksmith>& selected);

} // namespace vinselection

#endif
