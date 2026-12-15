#include "vineconomics.h"

namespace vineconomics {

bool Validate(const std::vector<Stage>& stages, const Bounds& bounds)
{
    if (bounds.maximumSubsidy <= 0 ||
        bounds.maximumRecipients == 0 ||
        bounds.maximumStages == 0 ||
        stages.empty() || stages.size() > bounds.maximumStages ||
        stages.front().minimumAccounts != 0)
        return false;

    for (std::size_t i = 0; i < BURN_COUNT; ++i) {
        if (bounds.minimumBurns[i] <= 0 ||
            bounds.maximumBurns[i] < bounds.minimumBurns[i])
            return false;
    }

    for (std::size_t i = 0; i < stages.size(); ++i) {
        const Stage& stage = stages[i];
        const Values& values = stage.values;
        if (i != 0 &&
            stage.minimumAccounts <= stages[i - 1].minimumAccounts)
            return false;
        if (values.subsidy <= 0 ||
            values.subsidy > bounds.maximumSubsidy ||
            values.recipients == 0 ||
            values.recipients > bounds.maximumRecipients)
            return false;
        // Prevent configured payouts smaller than one atomic unit.
        if (values.subsidy < int64_t(values.recipients))
            return false;
        for (std::size_t j = 0; j < BURN_COUNT; ++j) {
            if (values.burns[j] < bounds.minimumBurns[j] ||
                values.burns[j] > bounds.maximumBurns[j])
                return false;
        }
    }
    return true;
}

bool Resolve(const std::vector<Stage>& stages, const Bounds& bounds,
             uint64_t qualifiedAccounts, Values& output)
{
    if (qualifiedAccounts == 0 || !Validate(stages, bounds))
        return false;

    const Stage* chosen = &stages.front();
    for (const Stage& stage : stages) {
        if (stage.minimumAccounts > qualifiedAccounts)
            break;
        chosen = &stage;
    }

    Values result = chosen->values;
    if (qualifiedAccounts < result.recipients)
        result.recipients = uint32_t(qualifiedAccounts);
    output = result;
    return true;
}

bool Split(int64_t subsidy, uint32_t recipients,
           std::vector<int64_t>& output)
{
    if (subsidy <= 0 || recipients == 0 ||
        subsidy < int64_t(recipients))
        return false;

    const int64_t base = subsidy / recipients;
    const int64_t remainder = subsidy % recipients;
    std::vector<int64_t> result(recipients, base);
    for (int64_t i = 0; i < remainder; ++i)
        ++result[std::size_t(i)];
    output.swap(result);
    return true;
}

} // namespace vineconomics
