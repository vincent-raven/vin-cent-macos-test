
#include "chainparamsbase.cpp"
#include <iostream>
#include <stdexcept>

int main(int argc,char** argv)
{
    int checks=0,failures=0;
    auto check=[&](bool ok,const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout<<(ok ? "PASS: " : "FAIL: ")<<label<<'\n';
    };
    auto flags=[](bool test,bool reg,bool vin) {
        gArgs.ForceSetArg("-testnet",test ? "1" : "0");
        gArgs.ForceSetArg("-regtest",reg ? "1" : "0");
        gArgs.ForceSetArg("-vindev",vin ? "1" : "0");
    };
    try {
        if (argc!=2 || !fs::path(argv[1]).is_absolute())
            throw std::runtime_error("Expected absolute private data directory");
        const fs::path privateDir=fs::canonical(fs::path(argv[1]));
        gArgs.ForceSetArg("-datadir",privateDir.string());

        flags(false,false,false);
        check(ChainNameFromCommandLine()==CBaseChainParams::MAIN,
              "no selector retains the existing main-network default");
        flags(true,false,false);
        check(ChainNameFromCommandLine()==CBaseChainParams::TESTNET,
              "testnet selector retains its existing network");
        flags(false,true,false);
        check(ChainNameFromCommandLine()==CBaseChainParams::REGTEST,
              "regtest selector retains its existing network");
        flags(false,false,true);
        check(ChainNameFromCommandLine()==CBaseChainParams::VINDEV,
              "vindev explicitly selects its separate development identity");

        bool conflicts=true;
        for (int mask : {3,5,6,7}) {
            flags(mask&1,mask&2,mask&4);
            bool rejected=false;
            try { ChainNameFromCommandLine(); }
            catch (const std::runtime_error&) { rejected=true; }
            conflicts=conflicts && rejected;
        }
        check(conflicts,
              "all conflicting combinations of network selectors are rejected");

        auto vin=CreateBaseChainParams(CBaseChainParams::VINDEV);
        auto main=CreateBaseChainParams(CBaseChainParams::MAIN);
        auto test=CreateBaseChainParams(CBaseChainParams::TESTNET);
        auto reg=CreateBaseChainParams(CBaseChainParams::REGTEST);
        check(vin->DataDir()=="vindev" && vin->RPCPort()==28444 &&
              vin->RPCPort()!=main->RPCPort() &&
              vin->RPCPort()!=test->RPCPort() &&
              vin->RPCPort()!=reg->RPCPort(),
              "development data directory and RPC port are distinct");

        check(main->DataDir().empty() && main->RPCPort()==38442 &&
              test->DataDir()=="testnet1" && test->RPCPort()==48442 &&
              reg->DataDir()=="regtest" && reg->RPCPort()==28442,
              "all three inherited base profiles remain unchanged");

        SelectBaseParams(CBaseChainParams::VINDEV);
        ClearDatadirCache();
        check(GetDataDir(false)==privateDir &&
              GetDataDir(true)==privateDir/"vindev" &&
              fs::is_directory(privateDir/"vindev"),
              "actual data-directory resolution isolates vindev beneath the private root");

        SelectBaseParams(CBaseChainParams::REGTEST);
        ClearDatadirCache();
        check(GetDataDir(true)==privateDir/"regtest" &&
              GetDataDir(false)==privateDir,
              "switching base profiles clears directory-cache isolation correctly");

        bool rejected=false;
        try { CreateBaseChainParams("vin-unknown-fixture"); }
        catch (const std::runtime_error&) { rejected=true; }
        check(rejected,"unknown network names remain rejected");
    } catch (const std::exception& error) {
        check(false,error.what());
    }
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<'\n';
    return checks==10 && failures==0 ? 0 : 1;
}
