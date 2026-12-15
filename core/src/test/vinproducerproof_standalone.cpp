#include "vinproducerproof.h"

#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "random.h"
#include "script/standard.h"

#include <iostream>

static uint160 NodeId(const CPubKey& pub)
{
    return Hash160(
        GetScriptForDestination(CKeyID(pub.GetID())));
}

int main()
{
    RandomInit();
    ECC_Start();

    int failures = 0;

    {
        ECCVerifyHandle verifyHandle;

        auto check = [&](bool ok, const char* label) {
            std::cout << (ok ? "PASS: " : "FAIL: ")
                      << label << '\n';
            if (!ok)
                ++failures;
        };

        CKey a, b;
        a.MakeNewKey(true);
        b.MakeNewKey(true);

        vinproducer::Proof p;
        p.genesis = uint256S("1234");
        p.height = 100;
        p.parent = uint256S("5678");
        p.account = 100;
        p.node = NodeId(a.GetPubKey());
        p.candidate = uint256S("abcd");

        using vinproducer::Sign;
        using vinproducer::Verify;

        check(Sign(p, a),
              "authorized node signs proof");

        check(Verify(p, p.genesis, p.height,
                     p.parent, p.candidate),
              "valid proof independently verifies");

        auto changed = p;
        changed.account = 200;
        check(!Verify(changed, p.genesis, p.height,
                      p.parent, p.candidate),
              "changed account rejected");

        changed = p;
        changed.node = NodeId(b.GetPubKey());
        check(!Verify(changed, p.genesis, p.height,
                      p.parent, p.candidate),
              "changed node rejected");

        changed = p;
        ++changed.height;
        check(!Verify(changed, p.genesis, changed.height,
                      p.parent, p.candidate),
              "changed height invalidates signature");

        changed = p;
        changed.parent = uint256S("9999");
        check(!Verify(changed, p.genesis, p.height,
                      changed.parent, p.candidate),
              "changed parent invalidates signature");

        changed = p;
        changed.candidate = uint256S("eeee");
        check(!Verify(changed, p.genesis, p.height,
                      p.parent, changed.candidate),
              "changed candidate invalidates signature");

        check(!Verify(p, uint256S("ffff"), p.height,
                      p.parent, p.candidate),
              "cross-chain replay rejected");

        check(!Verify(p, p.genesis, p.height + 1,
                      p.parent, p.candidate),
              "wrong expected height rejected");

        check(!Verify(p, p.genesis, p.height,
                      uint256S("9999"), p.candidate),
              "wrong expected parent rejected");

        check(!Verify(p, p.genesis, p.height,
                      p.parent, uint256S("eeee")),
              "wrong expected candidate rejected");

        changed = p;
        changed.signature[10] ^= 1;
        check(!Verify(changed, p.genesis, p.height,
                      p.parent, p.candidate),
              "tampered signature rejected");

        changed = p;
        changed.signature.clear();
        check(!Verify(changed, p.genesis, p.height,
                      p.parent, p.candidate),
              "missing signature rejected");

        changed = p;
        changed.node = NodeId(b.GetPubKey());
        check(!Sign(changed, a) &&
              changed.signature.empty(),
              "wrong signing key rejected");

        changed = p;
        changed.account = 0;
        check(!Sign(changed, a),
              "invalid account rejected");

        changed = p;
        changed.height = 0;
        check(!Sign(changed, a),
              "invalid height rejected");
    }

    ECC_Stop();

    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
