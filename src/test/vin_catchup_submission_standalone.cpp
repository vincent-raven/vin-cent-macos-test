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


// Take a fresh copy and clear the cached validity flag for every call.
static bool ValidateFull(CBlock block, const CChainParams& params,
                         const std::string& expectedReason = "")
{
    block.fChecked = false;
    LOCK(cs_main);
    CValidationState state;
    const bool valid = TestBlockValidity(
        state, params, block, chainActive.Tip(), true, true);
    if (expectedReason.empty()) {
        if (!valid)
            std::cout << "INFO: full validation rejection: "
                      << state.GetRejectReason() << "\n";
        return valid;
    }
    if (valid || state.GetRejectReason() != expectedReason)
        std::cout << "INFO: expected " << expectedReason
                  << ", received " << state.GetRejectReason() << "\n";
    return !valid && state.GetRejectReason() == expectedReason;
}

static void FinalizeLikeProducer(CBlock& block, const CChainParams& params)
{
    LOCK(cs_main);
    const CBlockIndex* previous = chainActive.Tip();
    if (!previous)
        throw std::runtime_error("Finalization parent missing");
    unsigned int extra = 0;
    IncrementExtraNonce(&block, previous, extra);
    if (!params.MineBlocksOnDemand()) {
        block.nTime = lottery::ClampTimeToSlot(
            previous->nHeight + 1, params.GenesisBlock().nTime,
            GetTime(), previous->GetMedianTimePast());
    }
    block.fChecked = false;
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


        SetMockTime(start + 605);
        Attempt fullFixture = Build(locked, payout);
        if (!fullFixture.value)
            throw std::runtime_error("Full-check fixture construction failed");
        CBlock finalized = fullFixture.value->block;
        FinalizeLikeProducer(finalized, locked);

        check(finalized.GetBlockTime() < nKAWPOWActivationTime,
              "full-check fixture uses the configured pre-KawPoW hash path");

        check(finalized.GetBlockTime() == end - 1 &&
              ValidateFull(finalized, locked),
              "producer-style outage finalization passes full header and Merkle checks");

        uint256 unusedMix;
        const uint256 fullHash = finalized.GetHashFull(unusedMix);
        check(fullHash == finalized.GetHash() &&
              finalized.nNonce == 0 && finalized.nNonce64 == 0,
              "current full and fast block hashes agree without a nonce search");

        CBlock variedNonce = finalized;
        ++variedNonce.nNonce;
        check(variedNonce.GetHash() != finalized.GetHash() &&
              ValidateFull(variedNonce, locked),
              "nonce variation changes block identity but remains valid under current rules");

        CBlock wrongMerkle = finalized;
        wrongMerkle.hashMerkleRoot.SetNull();
        check(ValidateFull(wrongMerkle, locked, "bad-txnmrklroot"),
              "full validation rejects an incorrect transaction Merkle root");

        CBlock wrongTime = finalized;
        wrongTime.nTime = end;
        check(ValidateFull(wrongTime, locked, "bad-lottery-slot-time"),
              "full validation retains the locked-slot upper boundary");

        CBlock wrongTarget = finalized;
        wrongTarget.nBits ^= 1U;
        check(ValidateFull(wrongTarget, locked, "bad-diffbits"),
              "full validation retains expected header-target enforcement");

        SetMockTime(start + 665);
        Attempt afterFailures = Build(locked, payout);
        bool recoveredFull = false;
        if (afterFailures.value) {
            CBlock fresh = afterFailures.value->block;
            FinalizeLikeProducer(fresh, locked);
            recoveredFull = ValidateFull(fresh, locked);
        }
        check(recoveredFull &&
              chainActive.Tip() == parent &&
              parent->GetBlockHash() == parentHash &&
              pcoinsTip->GetBestBlock() == coinsBest &&
              mempool.size() == 0,
              "fresh producer-style finalization succeeds after failures without chain advancement");


        // Only this process's private TestingSetup database may advance.
        const int64_t catchupWall = GetTime();
        auto buildSubmission = [&]() {
            Attempt next = Build(locked, payout);
            if (!next.value)
                throw std::runtime_error("Catch-up template construction failed");
            CBlock result = next.value->block;
            FinalizeLikeProducer(result, locked);
            if (!ValidateFull(result, locked))
                throw std::runtime_error("Catch-up template failed full validation");
            result.fChecked = false;
            return result;
        };

        CBlock submissionFirst = buildSubmission();
        CBlock invalidSlotSubmission = submissionFirst;
        invalidSlotSubmission.nTime = start + lottery::SLOT_SECONDS;
        invalidSlotSubmission.fChecked = false;
        bool invalidSlotNew = false;
        const bool invalidSlotAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(invalidSlotSubmission),
            true, &invalidSlotNew);
        check(!invalidSlotAccepted &&
              chainActive.Tip() == parent &&
              pcoinsTip->GetBestBlock() == coinsBest,
              "actual submission rejects an out-of-slot block without advancing the private chain");

        bool firstNew = false;
        const bool firstAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(submissionFirst),
            true, &firstNew);
        const uint256 firstHash = submissionFirst.GetHash();
        check(firstAccepted && firstNew &&
              chainActive.Height() == 1 &&
              chainActive.Tip()->GetBlockHash() == firstHash &&
              pcoinsTip->GetBestBlock() == firstHash &&
              chainActive.Tip()->nChainWork ==
                  parent->nChainWork + arith_uint256(1),
              "first catch-up block advances the private tip and coins view");
        if (!firstAccepted || chainActive.Height() != 1)
            throw std::runtime_error("First catch-up submission failed");

        bool duplicateNew = true;
        const bool duplicateAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(submissionFirst),
            true, &duplicateNew);
        check(duplicateAccepted && !duplicateNew &&
              chainActive.Height() == 1 &&
              chainActive.Tip()->GetBlockHash() == firstHash &&
              pcoinsTip->GetBestBlock() == firstHash,
              "duplicate submission does not add a block or advance chain state");

        CBlock submissionSecond = buildSubmission();
        bool secondNew = false;
        const bool secondAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(submissionSecond),
            true, &secondNew);
        const uint256 secondHash = submissionSecond.GetHash();
        check(secondAccepted && secondNew &&
              submissionSecond.hashPrevBlock == firstHash &&
              chainActive.Height() == 2 &&
              chainActive.Tip()->GetBlockHash() == secondHash &&
              pcoinsTip->GetBestBlock() == secondHash,
              "second catch-up block extends the accepted first block");
        if (!secondAccepted || chainActive.Height() != 2)
            throw std::runtime_error("Second catch-up submission failed");

        CBlock submissionThird = buildSubmission();
        bool thirdNew = false;
        const bool thirdAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(submissionThird),
            true, &thirdNew);
        const uint256 thirdHash = submissionThird.GetHash();
        check(thirdAccepted && thirdNew &&
              submissionThird.hashPrevBlock == secondHash &&
              chainActive.Height() == 3 &&
              chainActive.Tip()->GetBlockHash() == thirdHash &&
              pcoinsTip->GetBestBlock() == thirdHash,
              "third catch-up block extends the accepted second block");
        if (!thirdAccepted || chainActive.Height() != 3)
            throw std::runtime_error("Third catch-up submission failed");

        const int64_t genesisTime = locked.GenesisBlock().nTime;
        check(GetTime() == catchupWall &&
              submissionFirst.GetBlockTime() ==
                  lottery::SlotStartTime(1, genesisTime) +
                  lottery::SLOT_SECONDS - 1 &&
              submissionSecond.GetBlockTime() ==
                  lottery::SlotStartTime(2, genesisTime) +
                  lottery::SLOT_SECONDS - 1 &&
              submissionThird.GetBlockTime() ==
                  lottery::SlotStartTime(3, genesisTime) +
                  lottery::SLOT_SECONDS - 1 &&
              chainActive.Tip()->nChainWork ==
                  parent->nChainWork + arith_uint256(3),
              "three historical slots catch up under one fixed mock clock with unit block weight");

        CBlock invalidTargetSubmission = submissionThird;
        invalidTargetSubmission.nBits ^= 1U;
        invalidTargetSubmission.fChecked = false;
        bool invalidTargetNew = false;
        const bool invalidTargetAccepted = ProcessNewBlock(
            locked, std::make_shared<const CBlock>(invalidTargetSubmission),
            true, &invalidTargetNew);
        check(!invalidTargetAccepted &&
              chainActive.Height() == 3 &&
              chainActive.Tip()->GetBlockHash() == thirdHash &&
              pcoinsTip->GetBestBlock() == thirdHash,
              "actual submission rejects incorrect target bits without disturbing the accepted tip");

        // Refresh the same trusted fixture identity for another candidate.
        const bool refreshedIdentity = lottery::GetRegistry().Heartbeat(
            payout, GetTime(), "slotfixture", 100, true);
        Attempt fourthCandidate = Build(locked, payout);
        bool fourthValid = false;
        if (fourthCandidate.value) {
            CBlock fourth = fourthCandidate.value->block;
            FinalizeLikeProducer(fourth, locked);
            fourthValid = fourth.hashPrevBlock == thirdHash &&
                          ValidateFull(fourth, locked);
        }
        check(refreshedIdentity && fourthValid &&
              chainActive.Height() == 3 &&
              chainActive.Tip()->GetBlockHash() == thirdHash &&
              pcoinsTip->GetBestBlock() == thirdHash &&
              mempool.size() == 0,
              "a fresh next candidate remains valid after rejected submissions");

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
    return checks == 28 && failures == 0 ? 0 : 1;
}
