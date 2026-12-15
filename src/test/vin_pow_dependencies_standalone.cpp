#include "arith_uint256.h"
#include "chain.h"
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


        // Synthetic indexes exercise the actual current chain comparator.
        CBlockIndex branchA;
        CBlockIndex branchB;
        CBlockIndex zeroTarget;
        uint256 hashA;
        uint256 hashB;
        hashA.SetHex("01");
        hashB.SetHex("02");
        branchA.phashBlock = &hashA;
        branchB.phashBlock = &hashB;
        branchA.nBits = 0x01010000;
        branchB.nBits = 0x207fffff;
        zeroTarget.nBits = 0;

        check(GetBlockProof(branchA) == arith_uint256(1) &&
              GetBlockProof(branchB) == arith_uint256(1) &&
              GetBlockProof(zeroTarget) == arith_uint256(1),
              "current block weight is one regardless of difficulty bits");

        branchA.nChainWork = arith_uint256(7);
        branchB.nChainWork = arith_uint256(8);
        check(PreferLotteryFork(&branchB, &branchA) &&
              !PreferLotteryFork(&branchA, &branchB),
              "greater accumulated block weight outranks target bits and tip hash");

        branchB.nChainWork = branchA.nChainWork;
        check(PreferLotteryFork(&branchA, &branchB) &&
              !PreferLotteryFork(&branchB, &branchA) &&
              !PreferLotteryFork(&branchA, &branchA),
              "equal-weight comparison uses the strictly smaller block hash");

        uint256 maximumHash;
        maximumHash.SetHex(
            "ffffffffffffffffffffffffffffffff"
            "ffffffffffffffffffffffffffffffff");
        check(CheckProofOfWork(maximumHash, 0, locked.GetConsensus()) &&
              CheckProofOfWork(maximumHash, branchA.nBits,
                               locked.GetConsensus()),
              "current proof-of-work function does not enforce a hash target");

        CBlock wrongBits = normal.value->block;
        wrongBits.nBits ^= 1U;
        check(Validate(wrongBits, locked, "bad-diffbits"),
              "real contextual validation still rejects incorrect header target bits");

        branchA.nChainWork = arith_uint256(7);
        branchB.nChainWork = arith_uint256(11);
        const int64_t spacing = locked.GetConsensus().nPowTargetSpacing;
        check(spacing > 0 &&
              GetBlockProofEquivalentTime(
                  branchB, branchA, branchB, locked.GetConsensus()) ==
                  4 * spacing &&
              GetBlockProofEquivalentTime(
                  branchA, branchB, branchA, locked.GetConsensus()) ==
                  -4 * spacing &&
              chainActive.Tip() == parent &&
              pcoinsTip->GetBestBlock() == coinsBest &&
              mempool.size() == 0,
              "equivalent-time helper uses block-count weight without advancing chain state");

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
    return checks == 18 && failures == 0 ? 0 : 1;
}
