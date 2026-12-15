
#ifndef VIN_RECORD_HISTORY_H
#define VIN_RECORD_HISTORY_H

#include "vinparticipationbranch.h"
#include "uint256.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

class CBlockIndex;

namespace vinfragments {

// VIN_HISTORICAL_RECORD_RECONSTRUCTION_V1
//
// Non-enforcing historical transport reader.
//
// The caller must independently authenticate the accepted
// parent and block reader. The caller also supplies the exact
// record digest and the permitted publication window.
//
// The returned bytes are NOT automatically authorized.
// Call the appropriate VINP2/VINE/VINK/VINH verifier.
//
// Failure clears output.

using RecordDigest = std::array<unsigned char, 32>;

bool ReadHistoricalRecord(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const vinparticipation::BlockReader& acceptedReader,
    int64_t firstHeight,
    int64_t lastHeight,
    size_t maxReplayBlocks,
    const RecordDigest& expectedDigest,
    std::vector<unsigned char>& record);

} // namespace vinfragments
#endif
