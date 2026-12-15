
// VIN_COMMITTEE_SIGNED_RECORD_REGRESSION_V1
// Synthetic bootstrap signing fixture; no consensus activation.

#include "vinbeaconrecord.h"
#include "random.h"

#include <cstdint>
#include <iostream>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool ok, const char* label)
{
    ++checks;
    if (!ok) ++failures;

    std::cout << (ok ? "PASS: " : "FAIL: ")
              << label << '\n';
}

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> secret(32, 0);
    secret.back() = n;

    CKey key;
    key.Set(secret.begin(), secret.end(), true);
    return key;
}

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;

        using namespace vinbeacon;

        const CKey issuer = Key(7);
        const CKey attacker = Key(8);
        const uint256 genesis = uint256S("01");

        CommitteeRecord record;
        record.genesis = genesis;
        record.activationHeight = 10;
        record.retirementHeight = 20;
        record.sequence = 1;
        record.publicKey.assign(48, 0x11);

        check(SignCommitteeRecord(record, issuer),
              "bootstrap authority signs committee record");

        check(VerifyCommitteeRecord(
                  record, genesis, issuer.GetPubKey()),
              "correct bootstrap issuer accepted");

        std::vector<unsigned char> encoded;

        check(EncodeCommitteeRecord(record, encoded) &&
              encoded.size() == 174,
              "fixed 174-byte record encoded");

        CommitteeRecord decoded;

        check(DecodeCommitteeRecord(encoded, decoded) &&
              RecordDigest(decoded) == RecordDigest(record) &&
              VerifyCommitteeRecord(
                  decoded, genesis, issuer.GetPubKey()),
              "record round trip preserves signed authorization");

        CScript script;

        check(MakeCommitteeRecordScript(record, script) &&
              ParseCommitteeRecordScript(script, decoded) &&
              VerifyCommitteeRecord(
                  decoded, genesis, issuer.GetPubKey()),
              "canonical OP_RETURN script round trip");

        check(!VerifyCommitteeRecord(
                  record, genesis, attacker.GetPubKey()),
              "wrong bootstrap issuer rejected");

        check(!VerifyCommitteeRecord(
                  record, uint256S("02"), issuer.GetPubKey()),
              "wrong chain genesis rejected");

        auto altered = record;
        altered.activationHeight = 11;

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "changed activation height invalidates signature");

        altered = record;
        altered.retirementHeight = 21;

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "changed retirement height invalidates signature");

        altered = record;
        altered.sequence = 2;

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "changed sequence invalidates signature");

        altered = record;
        altered.publicKey[0] ^= 1;

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "changed BLS key invalidates authorization");

        altered = record;
        altered.signature[20] ^= 1;

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "changed issuer signature rejected");

        auto shortened = encoded;
        shortened.pop_back();

        check(!DecodeCommitteeRecord(shortened, decoded),
              "truncated wire record rejected");

        auto extended = encoded;
        extended.push_back(0);

        check(!DecodeCommitteeRecord(extended, decoded),
              "trailing wire bytes rejected");

        auto badMarker = encoded;
        badMarker[0] = 'X';

        check(!DecodeCommitteeRecord(badMarker, decoded),
              "incorrect record marker rejected");

        auto badVersion = encoded;
        badVersion[4] = 2;

        check(!DecodeCommitteeRecord(badVersion, decoded),
              "unsupported record version rejected");

        CScript trailing = script;
        trailing << OP_TRUE;

        check(!ParseCommitteeRecordScript(trailing, decoded),
              "trailing script operation rejected");

        CScript wrongOpcode =
            CScript() << OP_TRUE << encoded;

        check(!ParseCommitteeRecordScript(wrongOpcode, decoded),
              "non-OP_RETURN record rejected");

        altered = record;
        altered.publicKey.clear();

        check(!SignCommitteeRecord(altered, issuer),
              "missing committee public key rejected");

        altered = record;
        altered.signature.clear();

        check(!VerifyCommitteeRecord(
                  altered, genesis, issuer.GetPubKey()),
              "missing issuer signature rejected");

        altered = record;
        altered.retirementHeight = 10;

        check(!SignCommitteeRecord(altered, issuer),
              "empty epoch interval rejected");

        altered = record;
        altered.activationHeight = 0;

        check(!SignCommitteeRecord(altered, issuer),
              "zero activation height rejected");

        altered = record;
        altered.sequence = 0;

        check(!SignCommitteeRecord(altered, issuer),
              "zero authorization sequence rejected");

        altered = record;
        altered.publicKey.clear();

        std::vector<unsigned char> leftover = {1,2,3};

        check(!EncodeCommitteeRecord(altered, leftover) &&
              leftover.empty(),
              "failed encoding clears output");

        std::cout << "CHECKS: " << checks << '\n';
        std::cout << "FAILURES: " << failures << '\n';
    }

    ECC_Stop();

    return failures == 0 && checks == 24 ? 0 : 1;
}
