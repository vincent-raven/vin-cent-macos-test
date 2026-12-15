#include "vinselection.h"
#include "hash.h"
#include "streams.h"
#include <string>

#include <algorithm>
#include <map>
#include <set>

namespace vinselection {

bool BuildEligibleSet(
    const std::vector<vinpulse::Pulse>& records,
    const std::vector<uint160>& activeIds,
    const uint256& genesis,
    const CPubKey& issuer,
    int64_t blockHeight,
    std::vector<uint160>& eligible)
{
    eligible.clear();

    if (blockHeight < 1)
        return false;

    std::set<uint160> active(activeIds.begin(), activeIds.end());

    if (active.size() != activeIds.size() ||
        active.count(uint160()) != 0)
        return false;

    // Keep the latest signed authorization for each meCo account.
    std::map<uint64_t, vinpulse::Pulse> latest;

    for (const auto& p : records) {
        if (p.sequence == 0 ||
            !vinpulse::Verify(p, genesis, issuer))
            return false;

        // Future authorizations are not active yet.
        if (p.startHeight > blockHeight)
            continue;

        auto it = latest.find(p.accountId);

        if (it == latest.end() ||
            p.sequence > it->second.sequence) {
            latest[p.accountId] = p;
        } else if (p.sequence == it->second.sequence &&
                   vinpulse::Digest(p) !=
                   vinpulse::Digest(it->second)) {
            // Conflicting signed statements: fail closed.
            eligible.clear();
            return false;
        }
    }

    std::set<uint160> usedNodes;

    for (const auto& item : latest) {
        const auto& p = item.second;

        if (!vinpulse::AuthorizesAt(p, blockHeight))
            continue;

        if (!active.count(p.nodeId))
            continue;

        // One node cannot represent multiple accounts.
        if (!usedNodes.insert(p.nodeId).second) {
            eligible.clear();
            return false;
        }

        eligible.push_back(p.nodeId);
    }

    std::sort(eligible.begin(), eligible.end());
    return true;
}

bool MatchesCommittedSet(
    const std::vector<uint160>& committed,
    const std::vector<uint160>& expected)
{
    return committed == expected &&
           std::adjacent_find(
               committed.begin(), committed.end()) ==
               committed.end() &&
           std::is_sorted(committed.begin(), committed.end());
}


std::vector<uint64_t> SelectAccounts(
    const std::vector<uint64_t>& accountIds,
    const uint256& seed,
    int winnerCount)
{
    std::vector<uint64_t> pool = accountIds;
    std::sort(pool.begin(), pool.end());

    if (std::adjacent_find(pool.begin(), pool.end()) != pool.end())
        return {};

    if (pool.empty() || winnerCount <= 0)
        return {};

    if (winnerCount >= (int)pool.size())
        return pool;

    std::vector<uint64_t> winners;
    winners.reserve(winnerCount);

    for (int i = 0; i < winnerCount; ++i) {
        CHashWriter writer(SER_GETHASH, 0);
        writer << std::string("VIN-CENT/BLOCKSMITH-ACCOUNT-V1");
        writer << seed;
        writer << uint32_t(i);

        const uint256 hash = writer.GetHash();

        uint64_t randomValue = 0;
        for (unsigned j = 0; j < 8; ++j)
            randomValue |= uint64_t(hash.begin()[j]) << (8 * j);

        const size_t index =
            size_t(i) + size_t(randomValue % (pool.size() - size_t(i)));

        std::swap(pool[i], pool[index]);
        winners.push_back(pool[i]);
    }

    return winners;
}


bool AssignBlocksmithNode(
    uint64_t accountId,
    const std::vector<uint160>& eligibleNodes,
    const uint256& seed,
    uint160& assignedNode)
{
    assignedNode.SetNull();

    if (accountId == 0 || eligibleNodes.empty())
        return false;

    std::vector<uint160> nodes = eligibleNodes;
    std::sort(nodes.begin(), nodes.end());

    if (nodes.front().IsNull() ||
        std::adjacent_find(nodes.begin(), nodes.end()) != nodes.end())
        return false;

    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/BLOCKSMITH-NODE-V1");
    writer << seed;
    writer << accountId;

    const uint256 hash = writer.GetHash();

    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= uint64_t(hash.begin()[i]) << (8 * i);

    assignedNode = nodes[value % nodes.size()];
    return true;
}


bool SelectBlocksmiths(
    const vinqpid::State& qpid,
    const std::vector<uint160>& activeIds,
    int64_t blockHeight,
    const uint256& seed,
    int winnerCount,
    std::vector<Blocksmith>& selected)
{
    selected.clear();

    if (blockHeight < 1 || winnerCount < 1)
        return false;

    const std::set<uint160> active(activeIds.begin(), activeIds.end());
    if (active.size() != activeIds.size() ||
        active.count(uint160()) != 0)
        return false;

    const auto candidates = qpid.EligibleAccounts(
        blockHeight, activeIds);

    std::vector<uint64_t> accounts;
    for (const auto& c : candidates)
        accounts.push_back(c.accountId);

    const auto winners = SelectAccounts(
        accounts, seed, winnerCount);

    const auto qualified = qpid.Qualified(blockHeight);
    std::vector<Blocksmith> result;

    for (uint64_t account : winners) {
        std::vector<uint160> nodes;

        for (const auto& p : qualified) {
            if (p.accountId == account &&
                active.count(p.nodeId))
                nodes.push_back(p.nodeId);
        }

        uint160 assigned;
        if (!AssignBlocksmithNode(
                account, nodes, seed, assigned))
            return false;

        result.push_back(Blocksmith{account, assigned});
    }

    selected.swap(result);
    return true;
}

} // namespace vinselection
