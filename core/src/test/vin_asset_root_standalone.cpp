#include "vineconomicburn.h"
#include "assets/assets.h"
#include "base58.h"
#include "chainparams.h"
#include "chainparamsbase.h"
#include "key.h"
#include "pubkey.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "uint256.h"
#include "vinassetpermissions.h"
#include <iostream>
#include <stdexcept>
static int checks = 0;
static void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
    ++checks;
    std::cout << "PASS: " << message << std::endl;
}
static CMutableTransaction issue(const std::string& name, AssetType type) {
    const CTxDestination destination = CKeyID(uint160());
    CScript receive = GetScriptForDestination(destination);
    CNewAsset asset(name, 10 * COIN, 0, 1, 0, "");
    CScript owner = receive;
    CScript issued = receive;
    asset.ConstructOwnerTransaction(owner);
    asset.ConstructTransaction(issued);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    tx.vout.emplace_back(GetBurnAmount(type),
        GetScriptForDestination(DecodeDestination(GetBurnAddress(type))));
    tx.vout.emplace_back(0, owner);
    tx.vout.emplace_back(0, issued);
    return tx;
}
static bool valid(const CMutableTransaction& tx) {
    std::string error;
    return CTransaction(tx).VerifyNewAsset(error);
}
int main() {
    ECC_Start();
    int result = 1;
    {
        ECCVerifyHandle verify;
        try {
            SelectParams(CBaseChainParams::VINDEV);
            auto good = issue("VINROOTTEST", AssetType::ROOT);
            vinassetburn::Policy deferred;
            deferred.deferAmounts = true;
            deferred.addresses = {{
                GetParams().IssueAssetBurnAddress(),
                GetParams().ReissueAssetBurnAddress(),
                GetParams().IssueSubAssetBurnAddress(),
                GetParams().IssueUniqueAssetBurnAddress(),
                GetParams().IssueMsgChannelAssetBurnAddress(),
                GetParams().IssueQualifierAssetBurnAddress(),
                GetParams().IssueSubQualifierAssetBurnAddress(),
                GetParams().IssueRestrictedAssetBurnAddress(),
                GetParams().AddNullQualifierTagBurnAddress()
            }};
            auto scheduled = good;
            scheduled.vout[0].nValue = 400 * COIN;
            check(vinassetburn::CheckIssue(
                      scheduled.vout[0], AssetType::ROOT, 1, &deferred),
                  "preliminary VIN check recognizes a nonlegacy root burn amount");
            scheduled.vout[0].scriptPubKey =
                GetScriptForDestination(CKeyID(uint160()));
            check(!vinassetburn::CheckIssue(
                      scheduled.vout[0], AssetType::ROOT, 1, &deferred),
                  "deferred root check still rejects the wrong burn destination");

            check(VinPermissionlessAssets(GetParams()) && valid(good),
                  "VIN development network accepts ordinary correctly burned root structure");
            auto wrong = good;
            wrong.vout[0].nValue -= 1;
            check(!valid(wrong), "incorrect root burn amount is rejected");
            wrong = good;
            wrong.vout[0].scriptPubKey =
                GetScriptForDestination(CKeyID(uint160()));
            check(!valid(wrong), "incorrect root burn destination is rejected");
            wrong = good;
            wrong.vout.erase(wrong.vout.begin());
            check(!valid(wrong), "missing root burn output is rejected");
            wrong = good;
            CScript otherOwner = GetScriptForDestination(CKeyID(uint160()));
            CNewAsset other("DIFFERENT", COIN, 0, 1, 0, "");
            other.ConstructOwnerTransaction(otherOwner);
            wrong.vout[1].scriptPubKey = otherOwner;
            check(!valid(wrong), "mismatched root owner-token name is rejected");
            wrong = good;
            wrong.vout.erase(wrong.vout.begin() + 1);
            check(!valid(wrong), "missing root owner token is rejected");
            wrong = good;
            wrong.vout.insert(wrong.vout.begin() + 1, good.vout.back());
            check(!valid(wrong), "multiple issue outputs are rejected");
            auto sub = issue("VINROOTTEST/CHILD", AssetType::SUB);
            check(!valid(sub), "subasset without parent owner return is rejected");
            CScript parentOwner = GetScriptForDestination(CKeyID(uint160()));
            CAssetTransfer transfer("VINROOTTEST!", COIN);
            transfer.ConstructTransaction(parentOwner);
            sub.vout.insert(sub.vout.begin() + 1, CTxOut(0, parentOwner));
            check(valid(sub), "subasset retains its parent-owner structural requirement");
            for (const auto& network : {
                    CBaseChainParams::REGTEST, CBaseChainParams::MAIN,
                    CBaseChainParams::TESTNET}) {
                SelectParams(network);
                check(!VinPermissionlessAssets(GetParams()) &&
                      !valid(issue("VINROOTTEST", AssetType::ROOT)),
                      "inherited network retains its prior root policy");
            }
            std::cout << "CHECKS: " << checks << "\nFAILURES: 0\n";
            result = 0;
        } catch (const std::exception& error) {
            std::cout << "FAIL: " << error.what()
                      << "\nCHECKS: " << checks << "\nFAILURES: 1\n";
        }
    }
    ECC_Stop();
    return result;
}
