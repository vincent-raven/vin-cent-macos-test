#include "core_io.h"
#include <univalue.h>

#include "assets/assets.h"
#include "base58.h"
#include "chainparams.h"
#include "chainparamsbase.h"
#include "key.h"
#include "pubkey.h"
#include "random.h"
#include "script/standard.h"
#include "utilstrencodings.h"
#include <iostream>
int main() {
    int checks = 0, failures = 0;
    RandomInit();
    ECC_Start();
    {
        ECCVerifyHandle verify;
        SelectParams(CBaseChainParams::REGTEST);
        CKey key;
        key.MakeNewKey(true);
        const CScript receiving =
            GetScriptForDestination(key.GetPubKey().GetID());
        auto emit = [&](const char* name, const CScript& script) {
            UniValue decoded(UniValue::VOBJ);
            ScriptPubKeyToUniv(script, decoded, true);
            const UniValue& data = find_value(decoded, "asset");
            const int64_t expected =
                std::string(name) == "expiring_transfer" ? 1793585000 : 0;
            bool ok = false;
            if (data.isObject()) {
                const UniValue& expiry = find_value(data, "expire_time");
                ok = expiry.isNull() ? expected == 0 :
                    expiry.isNum() && expiry.get_int64() == expected;
            }
            ++checks;
            if (!ok) ++failures;
            std::cout << (ok ? "PASS: " : "FAIL: ") << name
                      << " reports its exact encoded or absent expiry"
                      << std::endl;
        };
        CNewAsset asset("EXPIRYTEST", COIN, 0, 1, 0, "");
        CScript issued = receiving;
        asset.ConstructTransaction(issued);
        emit("issuance", issued);
        CScript owner = receiving;
        asset.ConstructOwnerTransaction(owner);
        emit("owner", owner);
        CReissueAsset reissue("EXPIRYTEST", COIN, -1, 1, "");
        CScript reissued = receiving;
        reissue.ConstructTransaction(reissued);
        emit("reissuance", reissued);
        CAssetTransfer plain("EXPIRYTEST", COIN);
        CScript transferred = receiving;
        plain.ConstructTransaction(transferred);
        emit("plain_transfer", transferred);
        CAssetTransfer timed("EXPIRYTEST", COIN,
                             std::string(32, 'a'), 1793585000);
        CScript expiring = receiving;
        timed.ConstructTransaction(expiring);
        emit("expiring_transfer", expiring);
    }
    ECC_Stop();
    std::cout << "CHECKS: " << checks << "\nFAILURES: "
              << failures << std::endl;
    return checks == 5 && failures == 0 ? 0 : 1;
}
