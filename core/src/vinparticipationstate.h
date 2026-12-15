#ifndef VINCENT_VINPARTICIPATIONSTATE_H
#define VINCENT_VINPARTICIPATIONSTATE_H

#include "vinparticipationcontext.h"
#include "vinselection.h"
#include <map>
#include <vector>

namespace vinparticipation {

struct Entry {
    uint64_t accountId = 0;
    uint160 nodeId;
    uint256 authorizationDigest;
};

// Isolated replay prototype. No node, wallet or consensus hooks.
// Copies provide independent branch snapshots for replay tests.
class ReplayState {
public:
    ReplayState(const uint256& genesis, const CPubKey& issuer,
                int64_t evidenceWindow, int64_t maxAnchorAge);

    // Caller must supply complete records from the specified block.
    // This prototype does not authenticate the block itself.
    // Blocks must extend this state's tip in consecutive height order.
    // Evidence uses parent QPID; updates take effect afterward.
    // Failure must leave the entire state unchanged.
    bool Append(
        int64_t height,
        const uint256& blockHash,
        const uint256& previousHash,
        const std::vector<vinpulse::Pulse>& registrations,
        const std::vector<Evidence>& evidence);

    // Derive the canonical account/node list for tipHeight + 1.
    // No caller-supplied active set or wall-clock input.
    bool Eligible(std::vector<Entry>& entries) const;

    // Current authorization and latest matching accepted participation.
    // Independent of account selection; failure leaves outputs unchanged.
    bool PublicationContext(uint64_t account, const uint160& node,
                            vinpulse::Pulse& authorization,
                            int64_t& latestInclusion) const;

    // Hash the reconstructed eligible set and its branch context.
    // Includes genesis, selection/cutoff heights, cutoff hash,
    // window settings, QPID root, and canonical eligible entries.
    bool Commitment(uint256& root) const;

    // Compare a supplied root with this state's reconstructed root.
    // Requires complete replay inputs; not a block-validation hook.
    bool MatchesCommitment(const uint256& supplied) const;

    // Isolated account-first selection from reconstructed eligibility.
    // The caller must derive seed from the agreed chain rules.
    // Reuses vinselection; does not create blocks or change payouts.
    // Successful selection may be empty; no fallback is introduced.
    // VIN_ACCOUNT_ONLY_SELECTION_V1
    // Select distinct eligible accounts, without assigning a node.
    // Zero qualifying nodes => no entry; one or more => one entry.
    // No consensus, producer or payout side effects.
    bool SelectBlocksmithAccounts(
        const uint256& seed,
        int winnerCount,
        std::vector<uint64_t>& accounts) const;

    // VIN_ACCOUNT_PRODUCER_MEMBERSHIP_V1
    // Verify selected account and qualifying node membership.
    // Does not authenticate a candidate block or producer signature.
    bool IsSelectedAccountNode(
        const uint256& seed, int winnerCount,
        uint64_t accountId, const uint160& nodeId) const;

    bool SelectBlocksmiths(
        const uint256& seed,
        int winnerCount,
        std::vector<vinselection::Blocksmith>& selected) const;

    int64_t Height() const { return tipHeight; }
    uint256 TipHash() const { return tipHash; }

    // Preserve current/future semantics while discarding expired history.
    // Failure leaves this state unchanged.
    bool CompactHistory();

private:
    struct Recorded {
        int64_t inclusionHeight;
        Evidence evidence;
    };

    uint256 genesis;
    CPubKey issuer;
    int64_t evidenceWindow;
    int64_t maxAnchorAge;
    int64_t tipHeight = 0;
    uint256 tipHash;
    vinqpid::State qpid;
    std::map<int64_t, uint256> ancestors;
    std::vector<Recorded> recorded;
};

} // namespace vinparticipation

#endif
