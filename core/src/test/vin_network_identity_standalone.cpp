
#include "chainparamsbase.cpp"
#include "primitives/block.cpp"
#include "chainparams.cpp"
#include "script/standard.h"
#include <iostream>
#include <map>

static std::vector<unsigned char> Magic(const CChainParams& p)
{
    return std::vector<unsigned char>(p.MessageStart(),p.MessageStart()+4);
}

static std::vector<std::string> Burns(const CChainParams& p)
{
    return {
        p.IssueAssetBurnAddress(),p.ReissueAssetBurnAddress(),
        p.IssueSubAssetBurnAddress(),p.IssueUniqueAssetBurnAddress(),
        p.IssueMsgChannelAssetBurnAddress(),p.IssueQualifierAssetBurnAddress(),
        p.IssueSubQualifierAssetBurnAddress(),p.IssueRestrictedAssetBurnAddress(),
        p.AddNullQualifierTagBurnAddress(),p.GlobalBurnAddress()
    };
}

struct Identity {
    uint256 genesis;
    uint256 merkle;
    std::vector<unsigned char> magic;
    std::vector<unsigned char> prefix;
    int port;
};
static Identity Capture(const CChainParams& p)
{
    Identity result;
    result.genesis=p.GetConsensus().hashGenesisBlock;
    result.merkle=p.GenesisBlock().hashMerkleRoot;
    result.magic=Magic(p);
    result.prefix=p.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
    result.port=p.GetDefaultPort();
    return result;
}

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
        std::map<std::string,Identity> inherited;
        for (const auto& name : {
                CBaseChainParams::MAIN,CBaseChainParams::TESTNET,
                CBaseChainParams::REGTEST})
            inherited.emplace(name,Capture(*CreateChainParams(name)));

        auto vin=CreateChainParams(CBaseChainParams::VINDEV);
        auto base=CreateBaseChainParams(CBaseChainParams::VINDEV);
        check(vin->NetworkIDString()=="vindev" && base->DataDir()=="vindev",
              "full factory resolves the separate VIN development identity");

        bool separate=true;
        for (const auto& item:inherited)
            separate=separate && Magic(*vin)!=item.second.magic;
        check(separate && Magic(*vin)==
              std::vector<unsigned char>({0x56,0x49,0x4e,0x44}),
              "development peer magic is distinct from all inherited networks");

        separate=true;
        for (const auto& item:inherited)
            separate=separate && vin->GetDefaultPort()!=item.second.port;
        check(separate && vin->GetDefaultPort()==29444 && base->RPCPort()==28444,
              "development peer and RPC ports use their separate assignments");

        SelectParams(CBaseChainParams::VINDEV,true);
        const CPubKey key(ParseHex(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
        const CTxDestination destination=key.GetID();
        const std::string address=EncodeDestination(destination);
        check(!address.empty() && address[0]=='V' &&
              IsValidDestinationString(address) &&
              GetScriptForDestination(DecodeDestination(address))==
                  GetScriptForDestination(destination),
              "selected development network encodes and decodes V receiving addresses");

        bool burns=true;
        for (const auto& address:Burns(GetParams()))
            burns=burns && !address.empty() && address[0]=='V' &&
                IsValidDestinationString(address) && GetParams().IsBurnAddress(address);
        check(burns,
              "all ten development burn addresses use valid V encodings");

        separate=true;
        for (const auto& item:inherited)
            separate=separate &&
                vin->GetConsensus().hashGenesisBlock!=item.second.genesis;
        check(separate,
              "development genesis is distinct from every inherited genesis");

        auto again=CreateChainParams(CBaseChainParams::VINDEV);
        check(again->GetConsensus().hashGenesisBlock==
                  vin->GetConsensus().hashGenesisBlock &&
              again->GenesisBlock().hashMerkleRoot==vin->GenesisBlock().hashMerkleRoot &&
              again->GenesisBlock().nTime==1795564800 &&
              again->GenesisBlock().nNonce==1,
              "repeated development construction produces identical genesis data");

        const CBlock& genesis=GetParams().GenesisBlock();
        check(genesis.GetHash()==GetParams().GetConsensus().hashGenesisBlock &&
              BlockMerkleRoot(genesis)==genesis.hashMerkleRoot &&
              genesis.hashPrevBlock.IsNull() && genesis.vtx.size()==1 &&
              genesis.vtx[0]->vin[0].scriptSig.size()>=2 &&
              genesis.vtx[0]->vin[0].scriptSig.size()<=100,
              "development genesis binds its actual header hash and valid coinbase length");

        BlockNetwork network;
        bool switches=true;
        network.SetNetwork("test");
        switches=switches && network.fOnTestnet && !network.fOnRegtest;
        network.SetNetwork("vindev");
        switches=switches && !network.fOnTestnet && network.fOnRegtest;
        network.SetNetwork("main");
        switches=switches && !network.fOnTestnet && !network.fOnRegtest;
        network.SetNetwork("regtest");
        switches=switches && !network.fOnTestnet && network.fOnRegtest;
        check(switches,
              "block-network selection resets flags between network identities");

        bool unchanged=true;
        for (const auto& item:inherited) {
            const auto current=Capture(*CreateChainParams(item.first));
            unchanged=unchanged &&
                current.genesis==item.second.genesis &&
                current.merkle==item.second.merkle &&
                current.magic==item.second.magic &&
                current.prefix==item.second.prefix &&
                current.port==item.second.port;
        }
        check(unchanged,
              "all inherited constructor identities remain unchanged");

        check(vin->DNSSeeds().empty() && vin->FixedSeeds().empty() &&
              vin->RequireStandard() && !vin->MineBlocksOnDemand() &&
              !vin->VinQualificationPolicy().enabled &&
              !vin->VinEconomicPolicy().enabled,
              "development identity has no seeds or implicit shared-authority activation");

        bool rejected=false;
        try { CreateChainParams("vin-unknown-fixture"); }
        catch (const std::runtime_error&) { rejected=true; }
        check(rejected,"full chain factory still rejects unknown networks");

        auto genesisRejected=[&](const CBlock& candidate,const std::string& reason) {
            try { CheckVinDevGenesis(candidate); }
            catch (const std::runtime_error& error) {
                return std::string(error.what())==reason;
            }
            return false;
        };

        CBlock changedHeader=vin->GenesisBlock();
        changedHeader.nNonce^=1;
        check(genesisRejected(changedHeader,"VIN development genesis hash mismatch"),
              "pinned genesis rejects an altered header with assertions disabled");

        CBlock changedMerkle=vin->GenesisBlock();
        changedMerkle.hashMerkleRoot.begin()[0]^=1;
        check(genesisRejected(changedMerkle,"VIN development genesis merkle mismatch"),
              "pinned genesis rejects an altered header Merkle root");

        CBlock changedTransaction=vin->GenesisBlock();
        CMutableTransaction transaction(*changedTransaction.vtx[0]);
        transaction.vout[0].nValue-=1;
        changedTransaction.vtx[0]=MakeTransactionRef(std::move(transaction));
        check(genesisRejected(changedTransaction,"VIN development genesis merkle mismatch"),
              "pinned genesis rejects changed transaction data under an unchanged header");

        std::cout<<"VINDEV_GENESIS_HASH="
                 <<vin->GetConsensus().hashGenesisBlock.GetHex()<<'\n';
        std::cout<<"VINDEV_GENESIS_MERKLE="
                 <<vin->GenesisBlock().hashMerkleRoot.GetHex()<<'\n';
    } catch (const std::exception& error) {
        check(false,error.what());
    }
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<'\n';
    return checks==15 && failures==0 ? 0 : 1;
}
