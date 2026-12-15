
#ifndef VIN_BEACON_RECORD_H
#define VIN_BEACON_RECORD_H

#include "uint256.h"
#include "key.h"
#include "script/script.h"

#include <cstdint>
#include <vector>

namespace vinbeacon {

// VIN_COMMITTEE_SIGNED_RECORD_V1
//
// Bootstrap authorization record, NOT decentralized governance.
//
// The issuer public key is supplied by independent trusted policy.
// The BLS committee public key is represented as 48 bytes.
// Its cryptographic validity is checked by the BLS verifier.
//
// The record's source block hash is NOT included in its signature:
// a record cannot sign the hash of the block containing itself.
//
// Source height/hash and chain acceptance must be established
// independently during historical replay.

struct CommitteeRecord {
    uint256 genesis;
    int64_t activationHeight = 0;
    int64_t retirementHeight = 0;
    uint64_t sequence = 0;
    std::vector<unsigned char> publicKey;
    std::vector<unsigned char> signature;
};

uint256 RecordDigest(const CommitteeRecord& record);

bool SignCommitteeRecord(
    CommitteeRecord& record,
    const CKey& issuer);

bool VerifyCommitteeRecord(
    const CommitteeRecord& record,
    const uint256& trustedGenesis,
    const CPubKey& trustedIssuer);

bool EncodeCommitteeRecord(
    const CommitteeRecord& record,
    std::vector<unsigned char>& output);

bool DecodeCommitteeRecord(
    const std::vector<unsigned char>& input,
    CommitteeRecord& output);

bool MakeCommitteeRecordScript(
    const CommitteeRecord& record,
    CScript& script);

bool ParseCommitteeRecordScript(
    const CScript& script,
    CommitteeRecord& record);

} // namespace vinbeacon
#endif
