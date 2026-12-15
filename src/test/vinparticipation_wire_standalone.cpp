#include "vinparticipationwire.h"
#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"
#include "primitives/block.h"
#include <algorithm>
#include <iostream>
#include <vector>

int main()
{
    ECC_Start();
    int failures = 0;
    {
        ECCVerifyHandle verifyHandle;
        using namespace vinparticipation;
        auto check = [&](bool ok, const char* label) {
            std::cout << (ok ? "PASS: " : "FAIL: ") << label << '\n';
            if (!ok) ++failures;
        };

        std::vector<unsigned char> secret(32, 0);
        secret.back() = 1;
        CKey key;
        key.Set(secret.begin(), secret.end(), true);
        Evidence e;
        e.genesis = uint256S("01");
        e.accountId = UINT64_C(0x0102030405060708);
        e.nodeId = Hash160(GetScriptForDestination(
            CKeyID(key.GetPubKey().GetID())));
        e.authorizationSequence = UINT64_C(0x1122334455667788);
        e.authorizationDigest = uint256S("02");
        e.anchorHeight = 100;
        e.anchorHash = uint256S("03");
        check(Sign(e, key), "signed wire fixture");

        std::vector<unsigned char> bytes;
        if (EncodeEvidence(e, bytes) && bytes.size() == 210) {
            check(true, "fixed 210-byte encoding");
            const std::vector<unsigned char> account{8,7,6,5,4,3,2,1};
            const std::vector<unsigned char> sequence{
                0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11};
            check(std::equal(account.begin(), account.end(), bytes.begin()+37),
                  "account field offset and little-endian encoding");
            check(std::equal(sequence.begin(), sequence.end(), bytes.begin()+65),
                  "sequence field offset and little-endian encoding");
            check(bytes[105] == 100 &&
                  std::all_of(bytes.begin()+106, bytes.begin()+113,
                              [](unsigned char b) { return b == 0; }),
                  "anchor height offset and little-endian encoding");
            check(std::equal(e.signature.begin(), e.signature.end(),
                             bytes.begin()+145),
                  "signature has no length prefix");

            Evidence decoded;
            check(DecodeEvidence(bytes, decoded) &&
                  Digest(decoded) == Digest(e) &&
                  decoded.signature == e.signature &&
                  VerifySignature(decoded, e.genesis),
                  "decode preserves every signed field and signature");

            auto bad = bytes;
            bad.pop_back();
            decoded = e;
            check(!DecodeEvidence(bad, decoded) &&
                  decoded.accountId == 0 && decoded.signature.empty(),
                  "truncated proof rejected and output cleared");
            bad = bytes;
            bad.push_back(0);
            check(!DecodeEvidence(bad, decoded), "extra proof byte rejected");
            bad = bytes;
            bad[4] = 2;
            check(!DecodeEvidence(bad, decoded), "unsupported version rejected");
            bad = bytes;
            std::fill(bad.begin()+37, bad.begin()+45, 0);
            check(!DecodeEvidence(bad, decoded), "zero account rejected");
            bad = bytes;
            bad[209] ^= 1;
            check(DecodeEvidence(bad, decoded) &&
                  !VerifySignature(decoded, e.genesis),
                  "decoding does not imply signature validity");

            CScript script;
            check(MakeEvidenceScript(e, script) && script.size() == 213 &&
                  script[0] == OP_RETURN && script[1] == OP_PUSHDATA1 &&
                  script[2] == 210, "canonical evidence script");
            check(ParseEvidenceScript(script, decoded) &&
                  Digest(decoded) == Digest(e), "canonical script round trip");

            auto blockFor = [&](const std::vector<CScript>& scripts) {
                CBlock block;
                for (const auto& item : scripts) {
                    CMutableTransaction tx;
                    tx.vout.emplace_back(0, CScript() << OP_TRUE);
                    tx.vout.emplace_back(0, item);
                    block.vtx.push_back(MakeTransactionRef(tx));
                }
                return block;
            };
            std::vector<Evidence> extracted;
            check(ExtractBlockEvidence(blockFor({script, script}), extracted) &&
                  extracted.size() == 2 &&
                  Digest(extracted[0]) == Digest(e) &&
                  Digest(extracted[1]) == Digest(e),
                  "all transactions and outputs scanned");

            auto rejectScript = [&](const CScript& malformed,
                                    const char* label) {
                extracted = {e};
                check(!ExtractBlockEvidence(
                          blockFor({script, malformed}), extracted) &&
                      extracted.empty(), label);
            };

            CScript nonminimal;
            nonminimal << OP_RETURN << OP_PUSHDATA2;
            nonminimal.push_back(210);
            nonminimal.push_back(0);
            nonminimal.insert(nonminimal.end(), bytes.begin(), bytes.end());
            rejectScript(nonminimal, "nonminimal push rejected atomically");

            auto malformed = script;
            malformed[2] = 255;
            rejectScript(malformed, "overstated push length rejected");
            malformed = script;
            malformed << OP_0;
            rejectScript(malformed, "trailing opcode rejected");

            bad = bytes;
            bad[4] = 2;
            rejectScript(CScript() << OP_RETURN << bad,
                         "unsupported block evidence version rejected");
            rejectScript(CScript() << OP_RETURN <<
                         std::vector<unsigned char>{'V','I','N','E'},
                         "truncated recognized record rejected");

            const auto unrelated = CScript() << OP_RETURN <<
                std::vector<unsigned char>{'x','V','I','N','E'};
            check(ExtractBlockEvidence(blockFor({unrelated}), extracted) &&
                  extracted.empty(), "embedded marker is not evidence");

            CBlock nullTx;
            nullTx.vtx.push_back(CTransactionRef());
            extracted = {e};
            check(!ExtractBlockEvidence(nullTx, extracted) && extracted.empty(),
                  "null transaction rejected and output cleared");

            Evidence invalid = e;
            invalid.signature.clear();
            bytes = {1};
            script = CScript() << OP_TRUE;
            check(!EncodeEvidence(invalid, bytes) && bytes.empty() &&
                  !MakeEvidenceScript(invalid, script) && script.empty(),
                  "failed encoding clears byte and script outputs");
        } else {
            check(false, "fixed 210-byte encoding");
        }
    }
    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
