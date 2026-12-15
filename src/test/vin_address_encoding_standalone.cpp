
#include "base58.h"
#include "chainparams.h"
#include "pubkey.h"
#include "script/standard.h"
#include "utilstrencodings.h"
#include <iostream>
#include <map>
#include <stdexcept>

static std::vector<std::string> BurnAddresses(const CChainParams& p)
{
    return {
        p.IssueAssetBurnAddress(), p.ReissueAssetBurnAddress(),
        p.IssueSubAssetBurnAddress(), p.IssueUniqueAssetBurnAddress(),
        p.IssueMsgChannelAssetBurnAddress(), p.IssueQualifierAssetBurnAddress(),
        p.IssueSubQualifierAssetBurnAddress(), p.IssueRestrictedAssetBurnAddress(),
        p.AddNullQualifierTagBurnAddress(), p.GlobalBurnAddress()
    };
}

class VAddressFixtureParams : public CChainParams {
public:
    explicit VAddressFixtureParams(const CChainParams& base) : CChainParams(base)
    {
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,70);
        std::vector<std::string*> addresses = {
            &strIssueAssetBurnAddress, &strReissueAssetBurnAddress,
            &strIssueSubAssetBurnAddress, &strIssueUniqueAssetBurnAddress,
            &strIssueMsgChannelAssetBurnAddress, &strIssueQualifierAssetBurnAddress,
            &strIssueSubQualifierAssetBurnAddress, &strIssueRestrictedAssetBurnAddress,
            &strAddNullQualifierTagBurnAddress, &strGlobalBurnAddress
        };
        for (auto address : addresses) {
            std::vector<unsigned char> payload;
            if (!DecodeBase58(address->c_str(),payload) || payload.size()!=25)
                throw std::runtime_error("Unexpected inherited burn encoding");
            payload.resize(21);
            if (EncodeBase58Check(payload)!=*address)
                throw std::runtime_error("Inherited burn checksum mismatch");
            payload[0]=70;
            *address=EncodeBase58Check(payload);
        }
    }
};

struct SelectedParamsGuard {
    CChainParams original;
    SelectedParamsGuard() : original(GetParams()) {}
    ~SelectedParamsGuard()
    {
        const_cast<CChainParams&>(GetParams())=original;
    }
};

int main()
{
    int checks=0,failures=0;
    auto check=[&](bool ok,const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout<<(ok ? "PASS: " : "FAIL: ")<<label<<'\n';
    };
    try {
        ECCVerifyHandle verify;
        SelectParams(CBaseChainParams::REGTEST);

        std::map<std::string,std::vector<unsigned char>> prefixes;
        std::map<std::string,uint256> genesis;
        for (const auto& name : {
                CBaseChainParams::MAIN,
                CBaseChainParams::TESTNET,
                CBaseChainParams::REGTEST}) {
            auto params=CreateChainParams(name);
            prefixes[name]=params->Base58Prefix(CChainParams::PUBKEY_ADDRESS);
            genesis[name]=params->GetConsensus().hashGenesisBlock;
        }

        const CPubKey publicKey(ParseHex(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
        if (!publicKey.IsFullyValid())
            throw std::runtime_error("Public address fixture key invalid");
        const CTxDestination destination=publicKey.GetID();
        const CScript originalScript=GetScriptForDestination(destination);
        const std::string originalAddress=EncodeDestination(destination);
        const auto oldBurns=BurnAddresses(GetParams());
        std::vector<CScript> burnScripts;
        for (const auto& address:oldBurns) {
            const auto decoded=DecodeDestination(address);
            if (!IsValidDestination(decoded))
                throw std::runtime_error("Inherited burn address invalid");
            burnScripts.push_back(GetScriptForDestination(decoded));
        }

        std::string receiving;
        {
            SelectedParamsGuard restore;
            VAddressFixtureParams candidate(GetParams());
            const_cast<CChainParams&>(GetParams())=candidate;

            std::vector<unsigned char> minimum(21,0),maximum(21,255);
            minimum[0]=70;
            maximum[0]=70;
            const auto low=EncodeBase58Check(minimum);
            const auto high=EncodeBase58Check(maximum);
            check(low.size()==34 && high.size()==34 &&
                  low[0]=='V' && high[0]=='V',
                  "actual fork encoder gives V addresses at both payload extremes");

            receiving=EncodeDestination(destination);
            check(receiving.size()==34 && receiving[0]=='V',
                  "wallet destination encoder produces a V-prefixed receiving address");

            const auto decoded=DecodeDestination(receiving);
            check(IsValidDestination(decoded) &&
                  GetScriptForDestination(decoded)==originalScript,
                  "V-address round trip preserves the receiving script");

            check(!IsValidDestinationString(originalAddress),
                  "private V profile rejects the inherited public-key address prefix");

            const auto newBurns=BurnAddresses(GetParams());
            bool preserved=newBurns.size()==burnScripts.size();
            bool recognized=true;
            for (size_t i=0;i<newBurns.size();++i) {
                const auto burn=DecodeDestination(newBurns[i]);
                preserved=preserved && !newBurns[i].empty() &&
                    newBurns[i][0]=='V' && IsValidDestination(burn) &&
                    GetScriptForDestination(burn)==burnScripts[i];
                recognized=recognized && GetParams().IsBurnAddress(newBurns[i]);
            }
            check(preserved,
                  "all ten inherited burn destinations retain their scripts after re-encoding");
            check(recognized && !GetParams().IsBurnAddress(receiving),
                  "re-encoded burn addresses remain distinct from an ordinary destination");

            std::cout<<"INFO: public test receiving address: "<<receiving<<'\n';
        }

        check(EncodeDestination(destination)==originalAddress &&
              !IsValidDestinationString(receiving),
              "restoring selected parameters restores the original address rules");

        bool unchanged=true;
        for (const auto& item:prefixes) {
            auto params=CreateChainParams(item.first);
            unchanged=unchanged &&
                params->Base58Prefix(CChainParams::PUBKEY_ADDRESS)==item.second &&
                params->GetConsensus().hashGenesisBlock==genesis[item.first];
        }
        check(unchanged,
              "main, test and regtest constructors retain their prefixes and genesis");
    } catch (const std::exception& error) {
        check(false,error.what());
    }
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<'\n';
    return checks==8 && failures==0 ? 0 : 1;
}
