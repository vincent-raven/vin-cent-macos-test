
#include "assets/assets.h"
#include "base58.h"
#include "chainparams.h"
#include "chainparamsbase.h"
#include "key.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "random.h"
#include "script/standard.h"
#include "vineconomicprofile.h"
#include "vineconomicupdates.h"
#include "vineconomicwire.h"
#include <iostream>
#include <stdexcept>
#include <vector>

static int Run()
{
    int checks=0,failures=0;
    const bool oldAccept=fAcceptDatacarrier;
    const unsigned oldLimit=nMaxDatacarrierBytes;
    auto check=[&](bool ok,const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout<<(ok?"PASS: ":"FAIL: ")<<label<<std::endl;
    };
    try {
        SelectParams(CBaseChainParams::REGTEST);
        if (nMaxDatacarrierBytes!=83)
            throw std::runtime_error("Expected the default 83-byte carrier limit");
        fAcceptDatacarrier=true;

        CKey issuer;
        issuer.MakeNewKey(true);
        const CPubKey publicKey=issuer.GetPubKey();
        const CScript receiving=GetScriptForDestination(publicKey.GetID());
        auto standard=[&](const CScript& script) {
            CMutableTransaction tx;
            tx.vin.emplace_back(COutPoint(uint256S("11"),0));
            tx.vout.emplace_back(COIN,receiving);
            tx.vout.emplace_back(0,script);
            std::string reason;
            return IsStandardTx(CTransaction(tx),reason,true);
        };
        auto carrier=[](const std::vector<unsigned char>& bytes) {
            return CScript()<<OP_RETURN<<bytes;
        };

        vineconomics::Update update;
        update.genesis=GetParams().GetConsensus().hashGenesisBlock;
        update.sequence=1;
        update.effectiveHeight=9;
        update.stages=vineconomics::RegtestStages(GetParams());
        CScript canonical;
        if (!vineconomics::SignUpdate(update,issuer) ||
            !vineconomics::MakeUpdateScript(update,canonical))
            throw std::runtime_error("Signed economic record preparation failed");

        auto iterator=canonical.begin();
        opcodetype opcode;
        std::vector<unsigned char> payload;
        if (!canonical.GetOp(iterator,opcode) || opcode!=OP_RETURN ||
            !canonical.GetOp(iterator,opcode,payload) ||
            iterator!=canonical.end() || payload.size()<=83)
            throw std::runtime_error("Canonical payload extraction failed");

        check(standard(canonical),
              "canonical signed VNEC is standard at the default carrier limit");
        check(standard(carrier(std::vector<unsigned char>(80,0x41))),
              "generic eighty-byte payload remains standard");
        check(!standard(carrier(std::vector<unsigned char>(81,0x41))),
              "generic eighty-one-byte payload remains rejected");

        auto changed=payload;
        changed[4]=2;
        check(!standard(carrier(changed)),
              "unsupported VNEC version is rejected");
        changed=payload;
        changed.pop_back();
        check(!standard(carrier(changed)),
              "truncated economic payload is rejected");
        changed=payload;
        changed.push_back(0);
        check(!standard(carrier(changed)),
              "trailing economic payload bytes are rejected");

        CScript nonminimal;
        nonminimal.push_back(OP_RETURN);
        nonminimal.push_back(OP_PUSHDATA4);
        const uint32_t size=payload.size();
        for (unsigned i=0;i<4;++i)
            nonminimal.push_back((size>>(8*i))&255);
        nonminimal.insert(nonminimal.end(),payload.begin(),payload.end());
        check(!standard(nonminimal),
              "nonminimal economic data push is rejected");

        CScript trailing=canonical;
        trailing<<OP_0;
        check(!standard(trailing),
              "trailing economic script opcode is rejected");

        // VNEC v1: magic4/version1/genesis32/sequence8/height8/lock1/count1.
        if (payload.size()<=54 || payload[54]!=update.stages.size())
            throw std::runtime_error("Economic wire header layout changed");
        changed=payload;
        changed[54]=65;
        check(!standard(carrier(changed)),
              "stage count above the wire limit is rejected");
        changed=payload;
        changed[53]=2;
        check(!standard(carrier(changed)),
              "noncanonical lock value is rejected");

        auto maximum=update;
        maximum.stages.clear();
        for (unsigned i=0;i<64;++i) {
            auto stage=update.stages.front();
            stage.minimumAccounts=i;
            maximum.stages.push_back(stage);
        }
        CScript maximumScript;
        check(vineconomics::MakeUpdateScript(maximum,maximumScript) &&
              standard(maximumScript),
              "canonical maximum-stage record remains within the parser relay bound");

        changed=payload;
        changed.back()^=1;
        const CScript unauthenticated=carrier(changed);
        vineconomics::Update decoded;
        check(vineconomics::ParseUpdateScript(unauthenticated,decoded) &&
              standard(unauthenticated) &&
              !vineconomics::VerifyUpdate(
                  decoded,update.genesis,publicKey,
                  vineconomics::RegtestBounds()),
              "structural relay does not substitute for issuer authentication");

        fAcceptDatacarrier=false;
        check(!standard(canonical),
              "disabled data-carrier policy still rejects economic records");
        fAcceptDatacarrier=true;

        changed=payload;
        changed[0]='N'; changed[1]='O'; changed[2]='P'; changed[3]='E';
        check(!standard(carrier(changed)),
              "unrecognized oversized record remains rejected");
    } catch (const std::exception& error) {
        ++failures;
        std::cout<<"FAIL: "<<error.what()<<std::endl;
    }
    fAcceptDatacarrier=oldAccept;
    nMaxDatacarrierBytes=oldLimit;
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<std::endl;
    return checks==14 && failures==0 ? 0:1;
}

int main()
{
    RandomInit();
    ECC_Start();
    int result;
    {
        ECCVerifyHandle verify;
        result=Run();
    }
    ECC_Stop();
    return result;
}
