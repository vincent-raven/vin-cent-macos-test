
// VIN_DUAL_HANDOFF_CERTIFICATE_WIRE_TEST_V1
// Synthetic only. No transaction relay or consensus activation.

#include "vinbeaconhandoffwire.h"
#include "vinbeaconhandoffapproval.h"
#include "blst.h"
#include "random.h"

#include <cstdint>
#include <iostream>
#include <vector>

static int checks = 0;
static int failures = 0;

static void check(bool good, const char* name)
{
    ++checks;
    if (!good) ++failures;

    std::cout << (good ? "PASS: " : "FAIL: ")
              << name << '\n';
}

static CKey Key(unsigned char n)
{
    std::vector<unsigned char> secret(32, 0);
    secret.back() = n;

    CKey key;
    key.Set(secret.begin(), secret.end(), true);
    return key;
}

static blst_scalar Scalar(uint64_t n)
{
    uint64_t words[4] = {n,0,0,0};
    blst_fr fr;
    blst_fr_from_uint64(&fr, words);

    blst_scalar result;
    blst_scalar_from_fr(&result, &fr);
    return result;
}

static std::vector<unsigned char> PublicKey(
    const blst_scalar& secret)
{
    blst_p1 point;
    blst_sk_to_pk_in_g1(&point, &secret);

    std::vector<unsigned char> bytes(48);
    blst_p1_compress(bytes.data(), &point);
    return bytes;
}

static std::vector<unsigned char> SignCommittee(
    const uint256& message,
    const blst_scalar& secret)
{
    static const unsigned char dst[] =
        "VIN_CENT_COMMITTEE_HANDOFF_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    blst_p2 hashPoint;
    blst_hash_to_g2(
        &hashPoint, message.begin(), 32,
        dst, sizeof(dst)-1, nullptr, 0);

    blst_p2 signature;
    blst_sign_pk_in_g1(
        &signature, &hashPoint, &secret);

    std::vector<unsigned char> bytes(96);
    blst_p2_compress(bytes.data(), &signature);
    return bytes;
}

int main()
{
    RandomInit();
    ECC_Start();

    {
        ECCVerifyHandle handle;
        using namespace vinbeacon;

        const CKey issuer = Key(7);
        const uint256 genesis = uint256S("01");
        const blst_scalar outgoingSecret = Scalar(17);

        HandoffCertificate certificate;

        certificate.record.genesis = genesis;
        certificate.record.activationHeight = 8;
        certificate.record.sequence = 1;
        certificate.record.outgoingKey =
            PublicKey(outgoingSecret);
        certificate.record.incomingKey =
            PublicKey(Scalar(19));

        check(SignHandoffRecord(
                  certificate.record, issuer),
              "bootstrap handoff signature created");

        certificate.committeeSignature =
            SignCommittee(
                CommitteeHandoffMessage(certificate.record),
                outgoingSecret);

        check(certificate.committeeSignature.size() == 96,
              "outgoing BLS approval created");

        auto authorized = [&](const HandoffCertificate& c) {
            return VerifyDualApprovedHandoff(
                c.record, genesis, 8,
                certificate.record.outgoingKey,
                issuer.GetPubKey(),
                c.committeeSignature);
        };

        check(authorized(certificate),
              "original dual-approved certificate authenticated");

        std::vector<unsigned char> bytes;

        check(EncodeHandoffCertificate(certificate, bytes) &&
              bytes.size() == 310,
              "canonical 310-byte certificate encoded");

        HandoffCertificate decoded;

        check(DecodeHandoffCertificate(bytes, decoded) &&
              decoded.record.activationHeight == 8 &&
              decoded.record.sequence == 1 &&
              decoded.record.outgoingKey ==
                  certificate.record.outgoingKey &&
              decoded.record.incomingKey ==
                  certificate.record.incomingKey,
              "certificate fields decoded exactly");

        check(authorized(decoded),
              "decoded certificate retains dual authorization");

        CScript script;

        check(MakeHandoffCertificateScript(
                  certificate, script),
              "canonical experimental OP_RETURN script encoded");

        check(ParseHandoffCertificateScript(script, decoded) &&
              authorized(decoded),
              "script round trip preserves dual authorization");

        auto badMarker = bytes;
        badMarker[0] = 'X';

        check(!DecodeHandoffCertificate(badMarker, decoded),
              "incorrect certificate marker rejected");

        auto badVersion = bytes;
        badVersion[4] = 2;

        check(!DecodeHandoffCertificate(badVersion, decoded),
              "unsupported certificate version rejected");

        auto shortBytes = bytes;
        shortBytes.pop_back();

        check(!DecodeHandoffCertificate(shortBytes, decoded),
              "truncated certificate rejected");

        auto longBytes = bytes;
        longBytes.push_back(0);

        check(!DecodeHandoffCertificate(longBytes, decoded),
              "trailing certificate bytes rejected");

        auto badIssuer = bytes;
        badIssuer[160] ^= 1;

        check(DecodeHandoffCertificate(badIssuer, decoded) &&
              !authorized(decoded),
              "altered bootstrap approval fails verification");

        auto badBls = bytes;
        badBls[235] ^= 1;

        check(DecodeHandoffCertificate(badBls, decoded) &&
              !authorized(decoded),
              "altered committee approval fails verification");

        auto badActivation = bytes;
        badActivation[37] ^= 1;

        check(DecodeHandoffCertificate(
                  badActivation, decoded) &&
              !authorized(decoded),
              "altered activation height fails verification");

        auto badSuccessor = bytes;
        badSuccessor[110] ^= 1;

        check(DecodeHandoffCertificate(
                  badSuccessor, decoded) &&
              !authorized(decoded),
              "altered successor key fails verification");

        auto missingApproval = certificate;
        missingApproval.committeeSignature.clear();

        std::vector<unsigned char> leftover = {1,2};

        check(!EncodeHandoffCertificate(
                  missingApproval, leftover) &&
              leftover.empty(),
              "missing committee approval cannot be encoded");

        auto missingKey = certificate;
        missingKey.record.incomingKey.clear();

        check(!EncodeHandoffCertificate(
                  missingKey, leftover),
              "missing incoming committee key rejected");

        CScript trailing = script;
        trailing << OP_TRUE;

        check(!ParseHandoffCertificateScript(
                  trailing, decoded),
              "trailing script operation rejected");

        CScript wrongOpcode =
            CScript() << OP_TRUE << bytes;

        check(!ParseHandoffCertificateScript(
                  wrongOpcode, decoded),
              "non-OP_RETURN certificate rejected");

        CScript nonminimal;
        nonminimal.push_back(OP_RETURN);
        nonminimal.push_back(OP_PUSHDATA4);

        const uint32_t length =
            static_cast<uint32_t>(bytes.size());

        for (unsigned i = 0; i < 4; ++i)
            nonminimal.push_back(
                static_cast<unsigned char>(
                    (length >> (8*i)) & 255));

        nonminimal.insert(
            nonminimal.end(), bytes.begin(), bytes.end());

        check(!ParseHandoffCertificateScript(
                  nonminimal, decoded),
              "nonminimal certificate push rejected");

        decoded = certificate;

        check(!DecodeHandoffCertificate(
                  shortBytes, decoded) &&
              decoded.committeeSignature.empty() &&
              decoded.record.signature.empty(),
              "failed decoding clears certificate output");

        std::cout << "CHECKS: " << checks << '\n';
        std::cout << "FAILURES: " << failures << '\n';
    }

    ECC_Stop();

    return checks == 22 && failures == 0 ? 0 : 1;
}
