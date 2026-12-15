#include <algorithm>
#include "vinparticipationstate.h"

#include <limits>
#include <utility>

namespace vinparticipation {

ReplayState::ReplayState(
    const uint256& chainGenesis, const CPubKey& trustedIssuer,
    int64_t window, int64_t anchorAge)
    : genesis(chainGenesis), issuer(trustedIssuer),
      evidenceWindow(window), maxAnchorAge(anchorAge),
      tipHash(chainGenesis)
{
    ancestors.emplace(0, genesis);
}

bool ReplayState::Append(
    int64_t height,
    const uint256& blockHash,
    const uint256& previousHash,
    const std::vector<vinpulse::Pulse>& registrations,
    const std::vector<Evidence>& evidence)
{
    if (genesis.IsNull() || !issuer.IsFullyValid() ||
        evidenceWindow < 1 || maxAnchorAge < 1 ||
        tipHeight == std::numeric_limits<int64_t>::max() ||
        height != tipHeight + 1 || blockHash.IsNull() ||
        previousHash != tipHash)
        return false;

    // Verify every item against the unchanged parent state.
    for (const auto& item : evidence) {
        const auto anchor = ancestors.find(item.anchorHeight);
        if (anchor == ancestors.end() ||
            !VerifyAdmission(item, genesis, anchor->second,
                             height, maxAnchorAge, qpid))
            return false;
    }

    ReplayState next = *this;
    if (!next.qpid.Apply(registrations, genesis, issuer))
        return false;

    for (const auto& item : evidence)
        next.recorded.push_back(Recorded{height, item});

    next.ancestors.emplace(height, blockHash);
    next.tipHeight = height;
    next.tipHash = blockHash;

    *this = std::move(next);
    return true;
}


bool ReplayState::PublicationContext(
    uint64_t account, const uint160& node,
    vinpulse::Pulse& authorization, int64_t& latestInclusion) const
{
    if (!account || node.IsNull() || genesis.IsNull() ||
        !issuer.IsFullyValid() || evidenceWindow < 1 || maxAnchorAge < 1 ||
        tipHeight == std::numeric_limits<int64_t>::max())
        return false;
    for (const auto& credential : qpid.Qualified(tipHeight + 1)) {
        if (credential.accountId != account || credential.nodeId != node)
            continue;
        const uint256 digest = vinpulse::Digest(credential);
        int64_t latest = 0;
        for (const auto& item : recorded) {
            const auto& e = item.evidence;
            if (item.inclusionHeight <= tipHeight &&
                e.accountId == account && e.nodeId == node &&
                e.authorizationSequence == credential.sequence &&
                e.authorizationDigest == digest)
                latest = std::max(latest, item.inclusionHeight);
        }
        authorization = credential;
        latestInclusion = latest;
        return true;
    }
    return false;
}

bool ReplayState::Eligible(std::vector<Entry>& entries) const
{
    entries.clear();

    if (genesis.IsNull() || !issuer.IsFullyValid() ||
        evidenceWindow < 1 || maxAnchorAge < 1 ||
        tipHeight == std::numeric_limits<int64_t>::max())
        return false;

    const int64_t selectionHeight = tipHeight + 1;
    const int64_t firstHeight =
        selectionHeight > evidenceWindow
            ? selectionHeight - evidenceWindow : 1;

    using Identity = std::pair<uint64_t, uint160>;
    std::map<Identity, vinpulse::Pulse> authorized;
    for (const auto& credential : qpid.Qualified(selectionHeight))
        authorized.emplace(
            Identity{credential.accountId, credential.nodeId},
            credential);

    std::map<Identity, Entry> eligible;
    std::map<uint160, uint64_t> owners;

    for (const auto& record : recorded) {
        if (record.inclusionHeight < firstHeight ||
            record.inclusionHeight > tipHeight)
            continue;

        const auto& item = record.evidence;
        const Identity identity{item.accountId, item.nodeId};
        const auto current = authorized.find(identity);
        if (current == authorized.end())
            continue;

        const auto& credential = current->second;
        const uint256 digest = vinpulse::Digest(credential);
        if (credential.sequence != item.authorizationSequence ||
            digest != item.authorizationDigest)
            continue;

        const auto owner = owners.emplace(item.nodeId, item.accountId);
        if (!owner.second && owner.first->second != item.accountId)
            return false;

        eligible.emplace(identity,
            Entry{item.accountId, item.nodeId, digest});
    }

    std::vector<Entry> result;
    result.reserve(eligible.size());
    for (const auto& item : eligible)
        result.push_back(item.second);

    entries.swap(result);
    return true;
}


// Retain exactly the history that can affect subsequent admission/eligibility.
// Latest authorization records are retained, including revocation sequences.
// Failure leaves this state unchanged.
bool ReplayState::CompactHistory()
{
    uint256 before;
    if (!Commitment(before) ||
        tipHeight == std::numeric_limits<int64_t>::max())
        return false;
    ReplayState next = *this;
    const int64_t selectionHeight = tipHeight + 1;
    const int64_t firstEvidence = selectionHeight > evidenceWindow
        ? selectionHeight - evidenceWindow : 1;
    const int64_t firstAnchor = selectionHeight > maxAnchorAge
        ? selectionHeight - maxAnchorAge : 1;
    next.recorded.erase(
        std::remove_if(next.recorded.begin(), next.recorded.end(),
            [&](const Recorded& record) {
                return record.inclusionHeight < firstEvidence;
            }),
        next.recorded.end());
    for (auto it = next.ancestors.begin(); it != next.ancestors.end();) {
        if (it->first != 0 && it->first < firstAnchor)
            it = next.ancestors.erase(it);
        else
            ++it;
    }
    uint256 after;
    if (!next.Commitment(after) || after != before) return false;
    *this = std::move(next);
    return true;
}

} // namespace vinparticipation
