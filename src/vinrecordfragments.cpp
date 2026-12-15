
#include "vinrecordfragments.h"
#include "crypto/sha256.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace {

constexpr size_t HEADER_SIZE = 39;
constexpr size_t MAX_PUSH_SIZE = 80;

using Digest = std::array<unsigned char, 32>;

Digest RecordHash(
    const std::vector<unsigned char>& data)
{
    Digest digest{};

    CSHA256()
        .Write(data.data(), data.size())
        .Finalize(digest.data());

    return digest;
}

struct Fragment {
    Digest digest{};
    unsigned index = 0;
    unsigned count = 0;
    std::vector<unsigned char> data;
};

bool DecodeFragment(
    const CScript& script,
    Fragment& output)
{
    output = Fragment();

    CScript::const_iterator cursor = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> bytes;

    if (!script.GetOp(cursor, opcode) ||
        opcode != OP_RETURN ||
        !script.GetOp(cursor, opcode, bytes) ||
        opcode > OP_PUSHDATA4 ||
        cursor != script.end())
        return false;

    if (script != (CScript() << OP_RETURN << bytes))
        return false;

    if (script.size() >
            vinfragments::MAX_SCRIPT_BYTES ||
        bytes.size() < HEADER_SIZE + 1 ||
        bytes.size() > MAX_PUSH_SIZE ||
        bytes[0] != 'V' ||
        bytes[1] != 'I' ||
        bytes[2] != 'N' ||
        bytes[3] != 'F' ||
        bytes[4] != 1)
        return false;

    output.index = bytes[37];
    output.count = bytes[38];

    if (output.count == 0 ||
        output.count > vinfragments::MAX_FRAGMENTS ||
        output.index >= output.count)
        return false;

    std::copy(
        bytes.begin() + 5,
        bytes.begin() + 37,
        output.digest.begin());

    output.data.assign(
        bytes.begin() + HEADER_SIZE,
        bytes.end());

    if (output.data.empty() ||
        output.data.size() >
            vinfragments::FRAGMENT_DATA_BYTES)
        return false;

    // Non-final fragments must be full.
    if (output.index + 1 < output.count &&
        output.data.size() !=
            vinfragments::FRAGMENT_DATA_BYTES)
        return false;

    return true;
}

} // namespace

namespace vinfragments {

bool MakeFragments(
    const std::vector<unsigned char>& record,
    std::vector<CScript>& scripts)
{
    scripts.clear();

    if (record.empty() ||
        record.size() > MAX_RECORD_BYTES)
        return false;

    const size_t count =
        (record.size() + FRAGMENT_DATA_BYTES - 1) /
        FRAGMENT_DATA_BYTES;

    if (count == 0 || count > MAX_FRAGMENTS)
        return false;

    const Digest digest = RecordHash(record);

    std::vector<CScript> produced;
    produced.reserve(count);

    for (size_t index = 0; index < count; ++index) {
        const size_t offset =
            index * FRAGMENT_DATA_BYTES;

        const size_t length = std::min(
            size_t(FRAGMENT_DATA_BYTES),
            record.size() - offset);

        std::vector<unsigned char> bytes;
        bytes.reserve(HEADER_SIZE + length);

        bytes.insert(
            bytes.end(), {'V','I','N','F',1});

        bytes.insert(
            bytes.end(),
            digest.begin(), digest.end());

        bytes.push_back(
            static_cast<unsigned char>(index));

        bytes.push_back(
            static_cast<unsigned char>(count));

        bytes.insert(
            bytes.end(),
            record.begin() + offset,
            record.begin() + offset + length);

        CScript script =
            CScript() << OP_RETURN << bytes;

        if (bytes.size() > MAX_PUSH_SIZE ||
            script.size() > MAX_SCRIPT_BYTES)
            return false;

        produced.push_back(std::move(script));
    }

    scripts.swap(produced);
    return true;
}

bool ReassembleFragments(
    const std::vector<CScript>& scripts,
    std::vector<unsigned char>& record)
{
    record.clear();

    if (scripts.empty() ||
        scripts.size() > MAX_FRAGMENTS)
        return false;

    std::vector<Fragment> fragments;
    fragments.reserve(scripts.size());

    for (const CScript& script : scripts) {
        Fragment item;

        if (!DecodeFragment(script, item))
            return false;

        fragments.push_back(std::move(item));
    }

    const unsigned count = fragments.front().count;
    const Digest digest = fragments.front().digest;

    if (fragments.size() != count)
        return false;

    std::vector<bool> seen(count, false);

    std::vector<std::vector<unsigned char>>
        ordered(count);

    for (const Fragment& item : fragments) {
        if (item.count != count ||
            item.digest != digest ||
            item.index >= count ||
            seen[item.index])
            return false;

        seen[item.index] = true;
        ordered[item.index] = item.data;
    }

    std::vector<unsigned char> assembled;

    for (unsigned i = 0; i < count; ++i) {
        if (!seen[i])
            return false;

        if (assembled.size() + ordered[i].size() >
            MAX_RECORD_BYTES)
            return false;

        assembled.insert(
            assembled.end(),
            ordered[i].begin(),
            ordered[i].end());
    }

    if (assembled.empty() ||
        RecordHash(assembled) != digest)
        return false;

    record.swap(assembled);
    return true;
}

} // namespace vinfragments
