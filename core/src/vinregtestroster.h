// Private regtest wire format. Sequence, rule version, count and account IDs
// are unsigned, big-endian integers.
#ifndef VINCENT_REGTEST_ROSTER_H
#define VINCENT_REGTEST_ROSTER_H

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vinregtestroster {
using Bytes = std::vector<unsigned char>;

struct Roster {
    uint64_t sequence = 0;
    uint64_t rule = 0;
    int recordedHeight = 0;
    std::vector<uint64_t> accounts;
};

inline uint64_t Number(const Bytes& bytes, size_t offset, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i)
        value = (value << 8) | bytes[offset + i];
    return value;
}

// Recognized output: one canonical OP_RETURN push containing VNR1, sequence
// (8), rule (8), count (2), account IDs (8 each), then a DER signature.
// Only a verified, newer full snapshot changes the state. Empty clears it.
template<class Verify>
bool Apply(const Bytes& data, const std::string& genesisHex, int height,
           Verify verify, Roster& active)
{
    static const Bytes magic{'V','N','R','1'};
    constexpr size_t header = 22;
    if (data.size() < header + 8 || data.size() > 520 ||
        !std::equal(magic.begin(), magic.end(), data.begin()))
        return false;
    const uint64_t sequence = Number(data, 4, 8);
    const uint64_t rule = Number(data, 12, 8);
    const size_t count = Number(data, 20, 2);
    const size_t end = header + 8 * count;
    if (sequence <= active.sequence || rule == 0 || count > 50 ||
        end + 8 > data.size() || data.size() > end + 72)
        return false;

    Roster next;
    next.sequence = sequence;
    next.rule = rule;
    next.recordedHeight = height;
    for (size_t p = header; p < end; p += 8) {
        const auto id = Number(data, p, 8);
        if (!id || (!next.accounts.empty() && id <= next.accounts.back()))
            return false;
        next.accounts.push_back(id);
    }

    const std::string domain = "VIN-CENT/REGTEST/MECO-ROSTER/v1/" + genesisHex;
    Bytes message(domain.begin(), domain.end());
    message.insert(message.end(), data.begin(), data.begin() + end);
    if (!verify(message, Bytes(data.begin() + end, data.end())))
        return false;
    active = std::move(next);
    return true;
}
} // namespace vinregtestroster
#endif
