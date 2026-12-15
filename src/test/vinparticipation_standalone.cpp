#include "vinparticipation.h"
#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"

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

        Evidence good;
        good.genesis = uint256S("01");
        good.accountId = 100;
        good.nodeId = Hash160(GetScriptForDestination(
            CKeyID(key.GetPubKey().GetID())));
        good.authorizationSequence = 7;
        good.authorizationDigest = uint256S("02");
        good.anchorHeight = 100;
        good.anchorHash = uint256S("03");

        check(Sign(good, key), "sign valid evidence");
        check(VerifySignature(good, good.genesis), "verify valid evidence");

        auto reject = [&](const char* label, auto change) {
            Evidence bad = good;
            change(bad);
            check(!VerifySignature(bad, good.genesis), label);
        };

        reject("genesis tampering", [](Evidence& e) {
            e.genesis = uint256S("04"); });
        reject("account tampering", [](Evidence& e) { ++e.accountId; });
        reject("node tampering", [](Evidence& e) {
            e.nodeId.SetNull(); });
        reject("sequence tampering", [](Evidence& e) {
            ++e.authorizationSequence; });
        reject("authorization digest tampering", [](Evidence& e) {
            e.authorizationDigest = uint256S("04"); });
        reject("anchor height tampering", [](Evidence& e) {
            ++e.anchorHeight; });
        reject("anchor hash tampering", [](Evidence& e) {
            e.anchorHash = uint256S("04"); });
        reject("signature tampering", [](Evidence& e) {
            if (!e.signature.empty()) e.signature[10] ^= 1; });
        reject("missing signature", [](Evidence& e) {
            e.signature.clear(); });

        check(!VerifySignature(good, uint256S("05")),
              "wrong expected chain");

        Evidence wrongDomain = good;
        check(key.SignCompact(uint256S("06"), wrongDomain.signature) &&
              !VerifySignature(wrongDomain, good.genesis),
              "unrelated signed digest rejected");

        secret.back() = 2;
        CKey wrongKey;
        wrongKey.Set(secret.begin(), secret.end(), true);
        Evidence attempt = good;
        check(!Sign(attempt, wrongKey) && attempt.signature.empty(),
              "wrong key rejected and signature cleared");

        CKey invalidKey;
        attempt = good;
        check(!Sign(attempt, invalidKey) && attempt.signature.empty(),
              "invalid key rejected and signature cleared");

        attempt = good;
        attempt.anchorHeight = -1;
        check(!Sign(attempt, key) && attempt.signature.empty(),
              "negative anchor rejected and signature cleared");
    }
    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
