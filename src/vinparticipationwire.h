#ifndef VINCENT_VINPARTICIPATIONWIRE_H
#define VINCENT_VINPARTICIPATIONWIRE_H

#include "vinparticipation.h"
#include "script/script.h"

class CBlock;

namespace vinparticipation {

// Fixed 210-byte format:
// VINE + version byte 1, genesis, account, node, authorization
// sequence/digest, anchor height/hash, and raw 65-byte signature.
// Integers use the project's fixed-width little-endian serialization.
// Parsing establishes format only, never authorization or validity.
bool EncodeEvidence(const Evidence& evidence,
                    std::vector<unsigned char>& output);
bool DecodeEvidence(const std::vector<unsigned char>& input,
                    Evidence& evidence);

// Exactly OP_RETURN followed by one canonical evidence push.
bool MakeEvidenceScript(const Evidence& evidence, CScript& script);
bool ParseEvidenceScript(const CScript& script, Evidence& evidence);

// Recognize VINE at the start of the first OP_RETURN data push.
// Reject malformed recognized records and unsupported versions.
// Scan every transaction output; failure clears the output vector.
// No connection to consensus validation or transaction relay policy.
bool ExtractBlockEvidence(const CBlock& block,
                          std::vector<Evidence>& evidence);

} // namespace vinparticipation

#endif
