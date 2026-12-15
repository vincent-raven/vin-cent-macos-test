
// VIN_RECORD_FRAGMENT_TRANSPORT_REGRESSION_V1
//
// Standalone CScript and SHA256 tests.
//
// Script-size compatibility only.
// Does not prove full IsStandardTx or mempool admission.

#include "vinrecordfragments.h"
#include "script/standard.h"

#include <algorithm>
#include <iostream>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool good, const char* label)
{
    ++checks;

    if (!good)
        ++failures;

    std::cout << (good ? "PASS: " : "FAIL: ")
              << label << '\n';
}

static std::vector<unsigned char> Bytes(size_t count)
{
    std::vector<unsigned char> data(count);

    for (size_t i = 0; i < count; ++i)
        data[i] = static_cast<unsigned char>(i & 255);

    return data;
}

int main()
{
    using namespace vinfragments;

    check(MAX_OP_RETURN_RELAY == 83,
          "existing default relay limit is 83 bytes");

    const auto original = Bytes(310);

    std::vector<CScript> fragments;

    check(MakeFragments(original, fragments) &&
          fragments.size() == 8,
          "310-byte certificate produces eight fragments");

    check(fragments.size() == 8 &&
          fragments.front().size() == 83,
          "full fragment occupies exactly 83 script bytes");

    bool withinLimit = fragments.size() == 8;

    for (const CScript& script : fragments) {
        withinLimit =
            withinLimit &&
            !script.empty() &&
            script[0] == OP_RETURN &&
            script.size() <= MAX_OP_RETURN_RELAY;
    }

    check(withinLimit,
          "all fragments fit the current script-size limit");

    std::vector<unsigned char> output;

    check(ReassembleFragments(fragments, output) &&
          output == original,
          "complete certificate reconstructs exactly");

    auto reversed = fragments;
    std::reverse(reversed.begin(), reversed.end());

    check(ReassembleFragments(reversed, output) &&
          output == original,
          "fragment order does not change reconstructed record");

    auto missing = fragments;
    missing.pop_back();

    check(!ReassembleFragments(missing, output),
          "missing fragment rejected");

    auto duplicate = fragments;
    duplicate.back() = duplicate.front();

    check(!ReassembleFragments(duplicate, output),
          "duplicate fragment index rejected");

    auto damaged = fragments;
    damaged.front().back() ^= 1;

    check(!ReassembleFragments(damaged, output),
          "modified record fragment rejected");

    std::vector<CScript> alternative;
    const bool otherReady =
        MakeFragments(Bytes(311), alternative);

    auto mixed = fragments;

    if (otherReady &&
        alternative.size() == fragments.size())
        mixed[1] = alternative[1];

    check(otherReady &&
          alternative.size() == fragments.size() &&
          !ReassembleFragments(mixed, output),
          "fragments from different records rejected");

    auto wrongMarker = fragments;
    wrongMarker.front()[3] = 'X';

    check(!ReassembleFragments(wrongMarker, output),
          "wrong VINF marker rejected");

    auto wrongVersion = fragments;
    wrongVersion.front()[7] = 2;

    check(!ReassembleFragments(wrongVersion, output),
          "unsupported VINF version rejected");

    auto wrongIndex = fragments;
    wrongIndex.front()[40] = 255;

    check(!ReassembleFragments(wrongIndex, output),
          "invalid fragment index rejected");

    auto wrongCount = fragments;
    wrongCount.front()[41] = 9;

    check(!ReassembleFragments(wrongCount, output),
          "inconsistent fragment count rejected");

    auto trailing = fragments;
    trailing.front() << OP_TRUE;

    check(!ReassembleFragments(trailing, output),
          "trailing script operation rejected");

    // PUSHDATA2 for an 80-byte fragment is nonminimal.
    std::vector<unsigned char> raw(
        fragments.front().begin() + 3,
        fragments.front().end());

    CScript nonminimal;

    nonminimal.push_back(OP_RETURN);
    nonminimal.push_back(OP_PUSHDATA2);

    nonminimal.push_back(
        static_cast<unsigned char>(raw.size()));

    nonminimal.push_back(0);

    nonminimal.insert(
        nonminimal.end(),
        raw.begin(),
        raw.end());

    auto badPush = fragments;
    badPush.front() = nonminimal;

    check(!ReassembleFragments(badPush, output),
          "nonminimal push encoding rejected");

    std::vector<CScript> vink;
    std::vector<CScript> vine;

    check(MakeFragments(Bytes(174), vink) &&
          vink.size() == 5,
          "174-byte VINK record uses five fragments");

    check(MakeFragments(Bytes(210), vine) &&
          vine.size() == 6,
          "210-byte VINE record uses six fragments");

    const CScript oversized =
        CScript() << OP_RETURN << Bytes(81);

    check(oversized.size() == 84 &&
          oversized.size() > MAX_OP_RETURN_RELAY,
          "81-byte payload exceeds default script budget");

    std::vector<CScript> rejected;

    check(!MakeFragments(
              Bytes(MAX_RECORD_BYTES + 1),
              rejected) &&
          rejected.empty(),
          "record above 4096 bytes rejected");

    check(!MakeFragments({}, rejected) &&
          rejected.empty(),
          "empty record rejected");

    output = original;

    check(!ReassembleFragments(missing, output) &&
          output.empty(),
          "failed reconstruction clears output");

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return checks == 22 && failures == 0 ? 0 : 1;
}
