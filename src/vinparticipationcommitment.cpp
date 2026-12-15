#include "vinparticipationstate.h"

#include "hash.h"
#include "streams.h"
#include <string>

namespace vinparticipation {

bool ReplayState::Commitment(uint256& root) const
{
    root.SetNull();

    std::vector<Entry> entries;
    if (!Eligible(entries))
        return false;

    // Eligible() has already checked selection-height overflow.
    const int64_t selectionHeight = tipHeight + 1;

    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/PARTICIPATION-SET/v1");
    writer << uint8_t(1);
    writer << genesis;
    writer << selectionHeight;
    writer << tipHeight;
    writer << tipHash;
    writer << evidenceWindow;
    writer << maxAnchorAge;
    writer << qpid.Root(selectionHeight);
    writer << uint64_t(entries.size());

    for (const auto& entry : entries) {
        writer << entry.accountId;
        writer << entry.nodeId;
        writer << entry.authorizationDigest;
    }

    root = writer.GetHash();
    return true;
}

bool ReplayState::MatchesCommitment(const uint256& supplied) const
{
    uint256 expected;
    return Commitment(expected) && supplied == expected;
}

} // namespace vinparticipation
