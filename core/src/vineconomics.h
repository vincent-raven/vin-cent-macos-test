#ifndef VIN_ECONOMICS_H
#define VIN_ECONOMICS_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace vineconomics {

// Integer atomic units; eight decimal places.
constexpr int64_t ATOMS_PER_VIN = 100000000;

// Ordering follows the inherited asset categories.
enum BurnType : std::size_t {
    ISSUE, REISSUE, SUBASSET, UNIQUE, CHANNEL,
    QUALIFIER, SUBQUALIFIER, RESTRICTED, TAG, BURN_COUNT
};

struct Values {
    int64_t subsidy = 0;
    uint32_t recipients = 0;
    std::array<int64_t, BURN_COUNT> burns{};
};

struct Stage {
    uint64_t minimumAccounts = 0;
    Values values;
};

// Bounds are supplied by trusted chain policy, never by an update record.
struct Bounds {
    int64_t maximumSubsidy = 0;
    uint32_t maximumRecipients = 0;
    std::array<int64_t, BURN_COUNT> minimumBurns{};
    std::array<int64_t, BURN_COUNT> maximumBurns{};
    std::size_t maximumStages = 0;
};

bool Validate(const std::vector<Stage>& stages, const Bounds& bounds);

// Caller supplies the account count from its accepted frozen chain state.
// This function does not count local peers or query external services.
// Outputs remain unchanged on failure.
bool Resolve(const std::vector<Stage>& stages, const Bounds& bounds,
             uint64_t qualifiedAccounts, Values& output);

// Split the subsidy only. Fees are handled separately by the existing
// payout path. Earlier selected accounts receive any atomic-unit remainder.
bool Split(int64_t subsidy, uint32_t recipients,
           std::vector<int64_t>& output);

} // namespace vineconomics
#endif
