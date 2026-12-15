
// VIN_COMMITTEE_DUAL_HANDOFF_TEST_V1
//
// Isolated cryptographic test.
// The trusted committee key is provided by the fixture.
// Does not implement DKG, governance, historical handoff
// extraction, or consensus enforcement.

#include "vinbeaconhandoffapproval.h"
#include "vinbeaconhandoff.h"

#include "blst.h"
#include "random.h"

#include <cstdint>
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

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> bytes(32, 0);
    bytes.back() = n;

    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);

    return key;
}

static blst_scalar Scalar(uint64_t number)
{
    uint64_t words[4] = {number, 0, 0, 0};

    blst_fr field;
    blst_fr_from_uint64(&field, words);

    blst_scalar scalar;
    blst_scalar_from_fr(&scalar, &field);

    return scalar;
}

static std::vector<unsigned char> PublicKey(
    const blst_scalar& secret)
{
    blst_p1 key;
    blst_sk_to_pk_in_g1(&key, &secret);

    std::vector<unsigned char> encoded(48);
    blst_p1_compress(encoded.data(), &key);

    return encoded;
}

static std::vector<unsigned char> SignMessage(
    const uint256& message,
    const blst_scalar& secret,
    bool wrongDomain = false)
{
    static const unsigned char handoffDst[] =
        "VIN_CENT_COMMITTEE_HANDOFF_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    static const unsigned char unrelatedDst[] =
        "VIN_CENT_UNRELATED_TEST_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    const unsigned char* dst =
        wrongDomain ? unrelatedDst : handoffDst;

    const size_t dstSize =
        wrongDomain
            ? sizeof(unrelatedDst) - 1
            : sizeof(handoffDst) - 1;

    blst_p2 hashPoint;

    blst_hash_to_g2(
        &hashPoint,
        message.begin(),
        32,
        dst,
        dstSize,
        nullptr,
        0);

    blst_p2 signature;

    blst_sign_pk_in_g1(
        &signature,
        &hashPoint,
        &secret);

    std::vector<unsigned char> result(96);

    blst_p2_compress(
        result.data(), &signature);

    return result;
}

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;

        using namespace vinbeacon;

        const uint256 genesis = uint256S("01");
        const CKey issuer = Key(7);
        const CKey attacker = Key(8);

        const blst_scalar outgoingSecret = Scalar(17);
        const blst_scalar incomingSecret = Scalar(19);
        const blst_scalar attackerSecret = Scalar(23);

        const auto outgoing = PublicKey(outgoingSecret);
        const auto incoming = PublicKey(incomingSecret);

        HandoffRecord record;
        record.genesis = genesis;
        record.activationHeight = 3;
        record.sequence = 1;
        record.outgoingKey = outgoing;
        record.incomingKey = incoming;

        check(SignHandoffRecord(record, issuer),
              "bootstrap issuer signs handoff");

        const uint256 message =
            CommitteeHandoffMessage(record);

        const auto committeeSignature =
            SignMessage(message, outgoingSecret);

        check(committeeSignature.size() == 96,
              "outgoing committee signs handoff message");

        auto verify = [&](
            const HandoffRecord& candidate,
            const uint256& chainGenesis,
            int64_t activation,
            const std::vector<unsigned char>& trustedKey,
            const CPubKey& issuerKey,
            const std::vector<unsigned char>& signature)
        {
            return VerifyDualApprovedHandoff(
                candidate,
                chainGenesis,
                activation,
                trustedKey,
                issuerKey,
                signature);
        };

        check(verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "bootstrap and committee dual approval accepted");

        check(message == CommitteeHandoffMessage(record),
              "committee handoff message deterministic");

        check(!verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), {}),
              "bootstrap signature alone insufficient");

        check(!verify(
                  record, genesis, 3, outgoing,
                  attacker.GetPubKey(), committeeSignature),
              "unauthorized bootstrap issuer rejected");

        check(!verify(
                  record, uint256S("02"), 3, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "foreign genesis rejected");

        check(!verify(
                  record, genesis, 4, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "incorrect activation height rejected");

        check(!verify(
                  record, genesis, 3, incoming,
                  issuer.GetPubKey(), committeeSignature),
              "incorrect outgoing committee rejected");

        auto changed = record;
        changed.incomingKey[0] ^= 1;

        check(!verify(
                  changed, genesis, 3, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "substituted successor committee rejected");

        changed = record;
        changed.sequence = 2;

        check(!verify(
                  changed, genesis, 3, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "altered sequence rejected");

        changed = record;
        changed.signature[20] ^= 1;

        check(!verify(
                  changed, genesis, 3, outgoing,
                  issuer.GetPubKey(), committeeSignature),
              "modified bootstrap signature rejected");

        const auto outsiderSignature =
            SignMessage(message, attackerSecret);

        check(!verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), outsiderSignature),
              "unauthorized BLS signer rejected");

        auto damagedSignature = committeeSignature;
        damagedSignature[20] ^= 1;

        check(!verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), damagedSignature),
              "corrupted committee BLS signature rejected");

        auto truncatedSignature = committeeSignature;
        truncatedSignature.pop_back();

        check(!verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), truncatedSignature),
              "incorrect BLS signature length rejected");

        const auto wrongDomainSignature =
            SignMessage(message, outgoingSecret, true);

        check(!verify(
                  record, genesis, 3, outgoing,
                  issuer.GetPubKey(), wrongDomainSignature),
              "signature from unrelated domain rejected");

        const HandoffPolicy policy{1, 3};

        AuthorityMachine accepted(policy);

        check(accepted.Apply(1, false) &&
              accepted.Apply(2, false),
              "bootstrap phase replayed");

        const bool authorized = verify(
            record, genesis, 3, outgoing,
            issuer.GetPubKey(), committeeSignature);

        check(authorized &&
              accepted.Apply(3, authorized) &&
              accepted.CommitteeMayAuthorize(),
              "dual-approved handoff activates state machine");

        check(!accepted.BootstrapMayAuthorize(),
              "bootstrap authority permanently removed");

        AuthorityMachine missing(policy);
        missing.Apply(1, false);
        missing.Apply(2, false);

        const bool issuerOnly = verify(
            record, genesis, 3, outgoing,
            issuer.GetPubKey(), {});

        check(!issuerOnly &&
              !missing.Apply(3, issuerOnly),
              "missing committee approval blocks transition");

        check(missing.Phase() == AuthorityPhase::Halted &&
              !missing.BootstrapMayAuthorize(),
              "failed transition cannot restore bootstrap");

        check(!accepted.Apply(4, true) &&
              accepted.Phase() == AuthorityPhase::Halted,
              "repeated handoff rejected after transition");

        std::cout << "CHECKS: " << checks << '\n';
        std::cout << "FAILURES: " << failures << '\n';
    }

    ECC_Stop();

    return checks == 22 && failures == 0 ? 0 : 1;
}
