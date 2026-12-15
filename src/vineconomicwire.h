#ifndef VIN_ECONOMIC_WIRE_H
#define VIN_ECONOMIC_WIRE_H

#include "vineconomicupdates.h"
#include "script/script.h"

namespace vineconomics {

// VNEC v1: bounded, fixed-width little-endian fields.
// Authentication and accepted-height rules remain separate.
constexpr std::size_t MAX_WIRE_STAGES = 64;
constexpr std::size_t MAX_UPDATE_BYTES = 120 + 92 * MAX_WIRE_STAGES;

bool EncodeUpdate(const Update& update,
                  std::vector<unsigned char>& output);
bool DecodeUpdate(const std::vector<unsigned char>& bytes,
                  Update& output);
bool MakeUpdateScript(const Update& update, CScript& output);
bool ParseUpdateScript(const CScript& script, Update& output);

} // namespace vineconomics
#endif
