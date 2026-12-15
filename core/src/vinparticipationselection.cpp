#include "vinparticipationstate.h"

#include <algorithm>

namespace vinparticipation {

// VIN_ACCOUNT_ONLY_SELECTION_IMPLEMENTATION_V1
bool ReplayState::SelectBlocksmithAccounts(
    const uint256& seed,
    int winnerCount,
    std::vector<uint64_t>& accounts) const
{
    accounts.clear();

    if (winnerCount < 1)
        return false;

    std::vector<Entry> entries;
    if (!Eligible(entries))
        return false;

    std::vector<uint64_t> eligibleAccounts;
    eligibleAccounts.reserve(entries.size());

    for (const auto& entry : entries) {
        if (entry.accountId == 0 || entry.nodeId.IsNull())
            return false;
        eligibleAccounts.push_back(entry.accountId);
    }

    // One candidate per account, irrespective of node count.
    std::sort(eligibleAccounts.begin(), eligibleAccounts.end());
    eligibleAccounts.erase(
        std::unique(eligibleAccounts.begin(), eligibleAccounts.end()),
        eligibleAccounts.end());

    if (eligibleAccounts.empty())
        return true;

    accounts = vinselection::SelectAccounts(
        eligibleAccounts, seed, winnerCount);

    return !accounts.empty();
}

// VIN_ACCOUNT_PRODUCER_MEMBERSHIP_IMPLEMENTATION_V1
bool ReplayState::IsSelectedAccountNode(
    const uint256& seed, int winnerCount,
    uint64_t accountId, const uint160& nodeId) const
{
    if (accountId == 0 || nodeId.IsNull() || winnerCount < 1)
        return false;

    std::vector<uint64_t> winners;
    if (!SelectBlocksmithAccounts(seed, winnerCount, winners))
        return false;

    if (std::find(winners.begin(), winners.end(), accountId)
        == winners.end())
        return false;

    std::vector<Entry> eligible;
    if (!Eligible(eligible))
        return false;

    return std::any_of(
        eligible.begin(), eligible.end(),
        [&](const Entry& entry) {
            return entry.accountId == accountId &&
                   entry.nodeId == nodeId;
        });
}

bool ReplayState::SelectBlocksmiths(
    const uint256& seed,
    int winnerCount,
    std::vector<vinselection::Blocksmith>& selected) const
{
    selected.clear();
    if (winnerCount < 1)
        return false;

    std::vector<Entry> entries;
    if (!Eligible(entries))
        return false;

    // Eligible() checks height overflow and derives entries entirely
    // from recorded evidence and the current branch's QPID state.
    std::vector<uint160> activeIds;
    activeIds.reserve(entries.size());
    for (const auto& entry : entries)
        activeIds.push_back(entry.nodeId);

    std::sort(activeIds.begin(), activeIds.end());

    // Preserve the existing account-first algorithm:
    // select distinct accounts, then assign one eligible node each.
    return vinselection::SelectBlocksmiths(
        qpid, activeIds, tipHeight + 1, seed, winnerCount, selected);
}

} // namespace vinparticipation
