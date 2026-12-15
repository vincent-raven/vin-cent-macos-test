// Standalone real mining-RPC slot-timing regression.
// Instrument a temporary RPC source with the companion Python adapter.
// Compile with VIN_RPC_EXPECT_FIXED=0 for the pre-fix RPC, or 1 for the fix.
// Both executables use the corrected builder and candidate runtime mode.
// Standalone real BlockAssembler slot-timing regression.
// Run separately in original or candidate mode with a private directory.
// Original mode tests the pre-correction miner.cpp revision.

#include "test_raven.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "lottery.h"
#include "miner.h"
#include "pow.h"
#include "script/standard.h"
#include "util.h"
#include "utiltime.h"
#include "validation.h"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

class SlotLockedParams : public CChainParams {
public:
    explicit SlotLockedParams(const CChainParams& base)
        : CChainParams(base)
    {
        fMineBlocksOnDemand = false;
    }
};

struct Attempt {
    std::unique_ptr<CBlockTemplate> value;
    std::string error;
};

static Attempt Build(const CChainParams& params, const CScript& script)
{
    Attempt result;
    try {
        result.value = BlockAssembler(params).CreateNewBlock(script);
    } catch (const std::exception& error) {
        result.error = error.what();
        std::cout << "INFO: assembler exception: "
                  << result.error << "\n";
    }
    return result;
}

static bool Validate(const CBlock& block, const CChainParams& params,
                     const std::string& expectedReason = "")
{
    LOCK(cs_main);
    CValidationState state;
    const bool valid = TestBlockValidity(
        state, params, block, chainActive.Tip(), false, false);
    if (expectedReason.empty()) {
        if (!valid)
            std::cout << "INFO: validation rejection: "
                      << state.GetRejectReason() << "\n";
        return valid && block.nBits == GetNextWorkRequired(
            chainActive.Tip(), &block, params.GetConsensus());
    }
    return !valid && state.GetRejectReason() == expectedReason;
}


#include "base58.h"
#include "rpc/server.h"
#include "univalue.h"

extern UniValue getblocktemplate(const JSONRPCRequest& request);
static const CChainParams* vinRpcParams = nullptr;
static std::unique_ptr<CBlock> vinRpcObserved;

const CChainParams& VinSlotRpcTestParams()
{
    if (!vinRpcParams)
        throw std::runtime_error("RPC test parameters not initialized");
    return *vinRpcParams;
}

void VinSlotRpcObserve(const CBlock& block)
{
    vinRpcObserved.reset(new CBlock(block));
}

static UniValue CallSlotRpc()
{
    vinRpcObserved.reset();
    JSONRPCRequest request;
    request.params = UniValue(UniValue::VARR);
    UniValue options(UniValue::VOBJ);
    UniValue rules(UniValue::VARR);
    rules.push_back("segwit");
    rules.push_back("csv");
    rules.push_back("testdummy");
    options.pushKV("rules", rules);
    request.params.push_back(options);
    return getblocktemplate(request);
}

int main(int argc, char** argv)
{
    int checks = 0;
    int failures = 0;
    auto check = [&](bool condition, const char* message) {
        ++checks;
        if (!condition) ++failures;
        std::cout << (condition ? "PASS: " : "FAIL: ")
                  << message << std::endl;
    };

    try {
        if (argc != 3)
            throw std::runtime_error("Expected mode and private directory");
        const std::string mode = argv[1];
        if (mode != "original" && mode != "candidate")
            throw std::runtime_error("Unknown test mode");
        const bool original = mode == "original";
        const fs::path privateDir(argv[2]);
        if (!privateDir.is_absolute() || !fs::is_directory(privateDir))
            throw std::runtime_error("Private directory unavailable");

        // Set the data location before constructing the project fixture.
        gArgs.ForceSetArg("-datadir", privateDir.string());
        gArgs.ForceSetArg("-listen", "0");
        gArgs.ForceSetArg("-dnsseed", "0");
        gArgs.ForceSetArg("-discover", "0");
        gArgs.ForceSetArg("-server", "0");
        ClearDatadirCache();

        TestingSetup fixture(CBaseChainParams::REGTEST);
        const CChainParams& onDemand = GetParams();
        SlotLockedParams locked(onDemand);
        const CBlockIndex* parent = chainActive.Tip();
        if (!parent)
            throw std::runtime_error("Fixture has no genesis parent");
        const uint256 parentHash = parent->GetBlockHash();
        const uint256 coinsBest = pcoinsTip->GetBestBlock();
        const int height = parent->nHeight + 1;
        const int64_t start = lottery::SlotStartTime(
            height, locked.GenesisBlock().nTime);
        const int64_t end = start + lottery::SLOT_SECONDS;

        const std::string prefix =
            fs::canonical(privateDir).string() + "/";
        const std::string fixturePath =
            fs::canonical(fixture.pathTemp).string();
        check(fixturePath.compare(0, prefix.size(), prefix) == 0,
              "project fixture uses a private temporary database");
        check(onDemand.MineBlocksOnDemand() &&
              !locked.MineBlocksOnDemand(),
              "test parameters enable the actual slot validation gate");
        check(parent->nHeight == 0 &&
              parentHash == onDemand.GetConsensus().hashGenesisBlock &&
              parent->GetMedianTimePast() < start,
              "real assembler starts from the isolated genesis parent");

        CKey payoutKey;
        payoutKey.MakeNewKey(true);
        const CScript payout =
            GetScriptForDestination(payoutKey.GetPubKey().GetID());
        lottery::SetBakedSeedForTest(false);
        lottery::GetRegistry().Reset();
        lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
        SetMockTime(start + 5);
        const bool registered = lottery::GetRegistry().Heartbeat(
            payout, start - 1, "slotfixture", 100, true);
        const auto active = lottery::GetRegistry().ActiveIdsForSlot(
            lottery::SlotFromHeight(height, locked.GenesisBlock().nTime));
        check(registered && active.size() == 1 &&
              active[0] == lottery::IdFromScript(payout),
              "legacy lottery fixture supplies one frozen payout identity");

        Attempt normal = Build(locked, payout);
        check(normal.value &&
              normal.value->block.GetBlockTime() == start + 5 &&
              Validate(normal.value->block, locked),
              "real assembler returns a valid normal-slot template");
        if (!normal.value)
            throw std::runtime_error("Normal-slot control failed");

        SetMockTime(start + 125);
        Attempt shortOutage = Build(locked, payout);
        const bool shortExpected = original
            ? (!shortOutage.value &&
               shortOutage.error.find("bad-lottery-slot-time") !=
                   std::string::npos)
            : (shortOutage.value &&
               shortOutage.value->block.GetBlockTime() == end - 1 &&
               Validate(shortOutage.value->block, locked));
        check(shortExpected,
              "short outage has the expected original/corrected builder result");

        SetMockTime(start + 605);
        Attempt longOutage = Build(locked, payout);
        const bool longExpected = original
            ? (!longOutage.value &&
               longOutage.error.find("bad-lottery-slot-time") !=
                   std::string::npos)
            : (longOutage.value &&
               longOutage.value->block.GetBlockTime() == end - 1 &&
               Validate(longOutage.value->block, locked));
        check(longExpected,
              "long outage has the expected original/corrected builder result");

        Attempt regtest = Build(onDemand, payout);
        check(regtest.value &&
              regtest.value->block.GetBlockTime() == start + 605 &&
              Validate(regtest.value->block, onDemand),
              "on-demand builder retains its unclamped timestamp behavior");

        CBlock outside = normal.value->block;
        outside.nTime = end;
        check(Validate(outside, locked, "bad-lottery-slot-time"),
              "real template validation still rejects the upper slot boundary");

        SetMockTime(start - 120);
        check(Validate(normal.value->block, locked, "time-too-new"),
              "real template validation still rejects a slot too far ahead");

        SetMockTime(start + 5);
        Attempt recovered = Build(locked, payout);
        check(recovered.value &&
              recovered.value->block.GetBlockTime() == start + 5 &&
              Validate(recovered.value->block, locked),
              "real assembler succeeds again after rejected validation calls");

        check(chainActive.Tip() == parent &&
              parent->GetBlockHash() == parentHash &&
              pcoinsTip->GetBestBlock() == coinsBest &&
              mempool.size() == 0,
              "template tests do not advance the chain or populate the mempool");


        gArgs.ForceSetArg("-bypassdownload", "1");
        gArgs.ForceSetArg("-miningaddress",
                         EncodeDestination(payoutKey.GetPubKey().GetID()));
        vinRpcParams = &locked;

        SetMockTime(start + 5);
        const UniValue rpcNormal = CallSlotRpc();
        check(vinRpcObserved &&
              find_value(rpcNormal, "curtime").get_int64() == start + 5 &&
              Validate(*vinRpcObserved, locked),
              "actual RPC handler returns a valid normal-slot template");

        auto expectedOutage = [&](const UniValue& response, int64_t wall) {
            if (!vinRpcObserved) return false;
            const int64_t expected = VIN_RPC_EXPECT_FIXED ? end - 1 : wall;
            return find_value(response, "curtime").get_int64() == expected &&
                   vinRpcObserved->GetBlockTime() == expected &&
                   (VIN_RPC_EXPECT_FIXED
                       ? Validate(*vinRpcObserved, locked)
                       : Validate(*vinRpcObserved, locked,
                                  "bad-lottery-slot-time"));
        };

        SetMockTime(start + 125);
        const UniValue rpcShort = CallSlotRpc();
        check(expectedOutage(rpcShort, start + 125),
              "actual RPC short-outage result matches original/corrected expectation");

        SetMockTime(start + 605);
        const UniValue rpcLong = CallSlotRpc();
        check(expectedOutage(rpcLong, start + 605),
              "actual cached RPC long-outage result matches original/corrected expectation");
        if (!vinRpcObserved)
            throw std::runtime_error("RPC template observation missing");

        check(find_value(rpcLong, "curtime").get_int64() ==
                  vinRpcObserved->GetBlockTime() &&
              std::stoul(find_value(rpcLong, "bits").get_str(), nullptr, 16) ==
                  vinRpcObserved->nBits &&
              find_value(rpcLong, "previousblockhash").get_str() ==
                  parentHash.GetHex(),
              "RPC timestamp difficulty and parent fields match its actual template");

        CBlock invalidRpc = *vinRpcObserved;
        invalidRpc.nTime = end;
        check(Validate(invalidRpc, locked, "bad-lottery-slot-time"),
              "actual RPC template still obeys the upper slot boundary");

        vinRpcParams = &onDemand;
        SetMockTime(start + 725);
        const UniValue rpcDemand = CallSlotRpc();
        check(vinRpcObserved &&
              find_value(rpcDemand, "curtime").get_int64() == start + 725 &&
              Validate(*vinRpcObserved, onDemand) &&
              chainActive.Tip() == parent &&
              pcoinsTip->GetBestBlock() == coinsBest &&
              mempool.size() == 0,
              "actual on-demand RPC refresh remains valid without advancing the chain");


        vinRpcParams = &locked;
        SetMockTime(start + 605);
        const UniValue bounds = CallSlotRpc();
        if (!vinRpcObserved)
            throw std::runtime_error("Metadata template observation missing");
        const CBlock boundsBlock = *vinRpcObserved;
        const int64_t reportedMin = find_value(bounds, "mintime").get_int64();
        const UniValue& reportedMax = find_value(bounds, "maxtime");
        const int64_t legacyMin = parent->GetMedianTimePast() + 1;

        check(reportedMin ==
                  (VIN_RPC_METADATA_FIXED ? start : legacyMin),
              "actual RPC advertises the expected original/corrected minimum time");

        check(VIN_RPC_METADATA_FIXED
                  ? (!reportedMax.isNull() && reportedMax.get_int64() == end - 1)
                  : reportedMax.isNull(),
              "actual RPC advertises an inclusive slot maximum only after correction");

        const int64_t reportedCurrent =
            find_value(bounds, "curtime").get_int64();
        check(reportedCurrent == end - 1 &&
              reportedCurrent >= reportedMin &&
              (!VIN_RPC_METADATA_FIXED ||
               reportedCurrent <= reportedMax.get_int64()) &&
              Validate(boundsBlock, locked),
              "returned current time fits its advertised bounds and validates");

        CBlock atMinimum = boundsBlock;
        atMinimum.nTime = reportedMin;
        {
            LOCK(cs_main);
            atMinimum.nBits = GetNextWorkRequired(
                parent, &atMinimum, locked.GetConsensus());
        }
        const bool minimumInside = reportedMin >= start && reportedMin < end;
        check(minimumInside
                  ? Validate(atMinimum, locked)
                  : Validate(atMinimum, locked, "bad-lottery-slot-time"),
              "real validation confirms whether the advertised minimum is usable");

        SetMockTime(start + 665);
        const UniValue cachedBounds = CallSlotRpc();
        const UniValue& cachedMax = find_value(cachedBounds, "maxtime");
        check(find_value(cachedBounds, "mintime").get_int64() == reportedMin &&
              find_value(cachedBounds, "curtime").get_int64() == end - 1 &&
              (VIN_RPC_METADATA_FIXED
                  ? (!cachedMax.isNull() && cachedMax.get_int64() == end - 1)
                  : cachedMax.isNull()) &&
              vinRpcObserved && Validate(*vinRpcObserved, locked),
              "cached RPC refresh preserves timestamp bounds after a later outage");

        vinRpcParams = &onDemand;
        SetMockTime(start + 725);
        const UniValue demandBounds = CallSlotRpc();
        check(find_value(demandBounds, "mintime").get_int64() == legacyMin &&
              find_value(demandBounds, "maxtime").isNull() &&
              find_value(demandBounds, "curtime").get_int64() == start + 725 &&
              vinRpcObserved && Validate(*vinRpcObserved, onDemand) &&
              chainActive.Tip() == parent &&
              pcoinsTip->GetBestBlock() == coinsBest &&
              mempool.size() == 0,
              "on-demand metadata remains unchanged without advancing chain state");

        vinRpcParams = nullptr;
        vinRpcObserved.reset();

        lottery::GetRegistry().Reset();
        lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
        lottery::SetBakedSeedForTest(false);
        SetMockTime(0);
    } catch (const std::exception& error) {
        ++failures;
        std::cout << "FAIL: runtime exception: " << error.what() << "\n";
        SetMockTime(0);
    }

    std::cout << "CHECKS: " << checks << "\n";
    std::cout << "FAILURES: " << failures << "\n";
    return checks == 24 && failures == 0 ? 0 : 1;
}
