#include "vinqpid.h"

#include "hash.h"
#include "streams.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <iterator>
#include <set>
#include <string>

namespace vinqpid {

bool GetRegtestIssuer(CPubKey& issuer)
{
    const std::vector<unsigned char> bytes = ParseHex(
        "02bd9917fb0f584a677bc3799be98b02e67c7bca303b35da0a6d534ac1906267df");

    issuer = CPubKey(bytes.begin(), bytes.end());
    return issuer.IsValid();
}




bool State::ApplyBlock(const CBlock& block,
                       const uint256& genesis,
                       const CPubKey& issuer)
{
    std::vector<vinpulse::Pulse> updates;

    if (!vinpulse::ExtractBlockRegistrations(block, updates))
        return false;

    // Apply() already uses a temporary copy and commits only
    // after every authorization has been verified.
    return Apply(updates, genesis, issuer);
}

bool State::Apply(
    const std::vector<vinpulse::Pulse>& updates,
    const uint256& genesis,
    const CPubKey& issuer)
{
    auto next = records;

    for (const auto& p : updates) {
        if (p.sequence == 0 ||
            !vinpulse::Verify(p, genesis, issuer))
            return false;

        auto key = std::make_pair(p.accountId, p.nodeId);
        auto it = next.find(key);

        if (it != next.end()) {
            if (p.sequence < it->second.sequence)
                return false;

            if (p.sequence == it->second.sequence) {
                if (vinpulse::Digest(p) !=
                    vinpulse::Digest(it->second))
                    return false;

                continue; // Identical replay is harmless.
            }
        }

        next[key] = p;
    }

    // A node cannot have overlapping ON authorizations
    // belonging to different meCo accounts.
    for (auto a = next.begin(); a != next.end(); ++a) {
        if (!a->second.enabled)
            continue;

        for (auto b = std::next(a); b != next.end(); ++b) {
            if (!b->second.enabled ||
                a->second.nodeId != b->second.nodeId ||
                a->second.accountId == b->second.accountId)
                continue;

            if (a->second.startHeight < b->second.endHeight &&
                b->second.startHeight < a->second.endHeight)
                return false;
        }
    }

    records.swap(next);
    return true;
}

std::vector<vinpulse::Pulse>
State::Qualified(int64_t height) const
{
    std::vector<vinpulse::Pulse> result;

    for (const auto& item : records) {
        if (vinpulse::AuthorizesAt(item.second, height))
            result.push_back(item.second);
    }

    return result;
}

std::vector<AccountCandidate> State::EligibleAccounts(
    int64_t height,
    const std::vector<uint160>& activeIds) const
{
    const std::set<uint160> active(activeIds.begin(), activeIds.end());
    std::map<uint64_t, uint160> representatives;

    for (const auto& p : Qualified(height)) {
        if (!active.count(p.nodeId))
            continue;

        auto it = representatives.find(p.accountId);
        if (it == representatives.end() || p.nodeId < it->second)
            representatives[p.accountId] = p.nodeId;
    }

    std::vector<AccountCandidate> result;
    for (const auto& entry : representatives)
        result.push_back(AccountCandidate{entry.first, entry.second});

    return result;
}

uint256 State::Root(int64_t height) const
{
    const auto qualified = Qualified(height);

    CHashWriter writer(SER_GETHASH, 0);

    writer << std::string("VIN-CENT/QPID1");
    writer << uint8_t(1);
    writer << height;
    writer << uint64_t(qualified.size());

    for (const auto& p : qualified) {
        writer << p.accountId;
        writer << p.nodeId;
        writer << vinpulse::Digest(p);
    }

    return writer.GetHash();
}

} // namespace vinqpid
