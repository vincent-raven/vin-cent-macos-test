
#ifndef VIN_RECORD_FRAGMENTS_H
#define VIN_RECORD_FRAGMENTS_H

#include "script/script.h"

#include <vector>

namespace vinfragments {

// VIN_RECORD_FRAGMENT_TRANSPORT_V1
//
// This module provides transport encoding and integrity
// verification only. It does not authorize VIN records,
// authenticate blockchain ancestry or enforce consensus.
//
// VINF wire fragment:
// 4 bytes: marker VINF
// 1 byte: version
// 32 bytes: SHA256 of complete record
// 1 byte: fragment index
// 1 byte: total fragments
// 1..41 bytes: fragment payload
//
// Each resulting OP_RETURN script is at most 83 bytes.
//
// Historical replay must separately enforce publication
// deadlines, accepted ancestry and complete authentication.

static constexpr unsigned MAX_RECORD_BYTES = 4096;
static constexpr unsigned FRAGMENT_DATA_BYTES = 41;
static constexpr unsigned MAX_FRAGMENTS = 100;
static constexpr unsigned MAX_SCRIPT_BYTES = 83;

bool MakeFragments(
    const std::vector<unsigned char>& record,
    std::vector<CScript>& scripts);

bool ReassembleFragments(
    const std::vector<CScript>& scripts,
    std::vector<unsigned char>& record);

} // namespace vinfragments

#endif
