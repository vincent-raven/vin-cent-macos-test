
#ifndef VIN_BEACON_HANDOFF_WIRE_H
#define VIN_BEACON_HANDOFF_WIRE_H

#include "vinbeaconhandoffproof.h"
#include "script/script.h"

#include <vector>

namespace vinbeacon {

// VIN_DUAL_HANDOFF_CERTIFICATE_WIRE_V1
//
// 310-byte experimental record:
// VINH | version | genesis | activation | sequence |
// outgoing BLS key | incoming BLS key |
// bootstrap signature | outgoing committee BLS signature.
//
// This format is not yet approved for transaction relay,
// consensus validation or production storage.
//
// Parsing establishes canonical encoding, NOT authorization.
// Call VerifyDualApprovedHandoff separately.

struct HandoffCertificate {
    HandoffRecord record;
    std::vector<unsigned char> committeeSignature;
};

bool EncodeHandoffCertificate(
    const HandoffCertificate& certificate,
    std::vector<unsigned char>& output);

bool DecodeHandoffCertificate(
    const std::vector<unsigned char>& input,
    HandoffCertificate& output);

bool MakeHandoffCertificateScript(
    const HandoffCertificate& certificate,
    CScript& script);

bool ParseHandoffCertificateScript(
    const CScript& script,
    HandoffCertificate& certificate);

} // namespace vinbeacon
#endif
