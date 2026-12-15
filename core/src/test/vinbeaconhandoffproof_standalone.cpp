
// VIN_COMMITTEE_HANDOFF_PROOF_TEST_V1
// Signed bootstrap evidence feeding an isolated policy machine.
// No decentralized approval or consensus activation.

#include "vinbeaconhandoffproof.h"
#include "vinbeaconhandoff.h"
#include "random.h"

#include <iostream>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool good, const char* label)
{
    ++checks;
    if (!good) ++failures;
    std::cout << (good ? "PASS: " : "FAIL: ")
              << label << '\n';
}

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> bytes(32, 0);
    bytes.back() = n;

    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);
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

        const std::vector<unsigned char> outgoing(48, 0x11);
        const std::vector<unsigned char> incoming(48, 0x22);

        HandoffRecord record;
        record.genesis = genesis;
        record.activationHeight = 3;
        record.sequence = 1;
        record.outgoingKey = outgoing;
        record.incomingKey = incoming;

        check(SignHandoffRecord(record, issuer),
              "bootstrap issuer signs explicit handoff");

        auto verify = [&](const HandoffRecord& r) {
            return VerifyHandoffRecord(
                r, genesis, 3,
                outgoing, issuer.GetPubKey());
        };

        check(verify(record),
              "valid handoff signature authenticated");

        check(HandoffDigest(record) == HandoffDigest(record),
              "handoff digest deterministic");

        check(!VerifyHandoffRecord(
                  record, genesis, 3, outgoing,
                  attacker.GetPubKey()),
              "unauthorized issuer rejected");

        check(!VerifyHandoffRecord(
                  record, uint256S("02"), 3,
                  outgoing, issuer.GetPubKey()),
              "foreign chain rejected");

        check(!VerifyHandoffRecord(
                  record, genesis, 4,
                  outgoing, issuer.GetPubKey()),
              "wrong activation height rejected");

        check(!VerifyHandoffRecord(
                  record, genesis, 3, incoming,
                  issuer.GetPubKey()),
              "wrong outgoing committee rejected");

        auto altered = record;
        altered.incomingKey[0] ^= 1;

        check(!verify(altered),
              "substituted incoming committee rejected");

        altered = record;
        altered.sequence = 2;

        check(!verify(altered),
              "modified authorization sequence rejected");

        altered = record;
        altered.signature[20] ^= 1;

        check(!verify(altered),
              "tampered issuer signature rejected");

        altered = record;
        altered.signature.clear();

        check(!verify(altered),
              "missing signature rejected");

        altered = record;
        altered.outgoingKey.clear();

        check(!verify(altered),
              "missing outgoing committee rejected");

        altered = record;
        altered.incomingKey = outgoing;

        check(!SignHandoffRecord(altered, issuer),
              "identical outgoing and incoming keys rejected");

        const HandoffPolicy policy{1, 3};
        AuthorityMachine machine(policy);

        check(machine.Apply(1, false) &&
              machine.Apply(2, false),
              "bootstrap history accepted");

        check(machine.Apply(3, verify(record)),
              "verified signed handoff activates transition");

        check(!machine.BootstrapMayAuthorize(),
              "bootstrap authority removed after signed handoff");

        check(machine.CommitteeMayAuthorize(),
              "decentralized phase enabled by verified evidence");

        AuthorityMachine missing(policy);
        missing.Apply(1, false);
        missing.Apply(2, false);

        check(!missing.Apply(3, verify(altered)),
              "invalid handoff proof fails closed");

        check(missing.Phase() == AuthorityPhase::Halted &&
              !missing.BootstrapMayAuthorize(),
              "invalid evidence never restores bootstrap");

        check(!missing.Apply(4, true),
              "late handoff cannot override halted state");

        std::cout << "CHECKS: " << checks << '\n';
        std::cout << "FAILURES: " << failures << '\n';
    }

    ECC_Stop();

    return checks == 20 && failures == 0 ? 0 : 1;
}
