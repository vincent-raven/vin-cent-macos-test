#include "chainparams.h"
#include "lottery.h"

#include "arith_uint256.h"
#include "chain.h"
#include "wallet/wallet.h"
#include "wallet/test/wallet_test_fixture.h"
#include <algorithm>

#ifndef ENABLE_WALLET
#error This isolated regression requires the configured wallet build.
#endif

extern CWallet* pwalletMain;
namespace lottery {
bool VinTestProduceOneBlock(const CChainParams&);
}

struct VinProducerWalletGuard {
    CWallet* wallet;
    explicit VinProducerWalletGuard(CWallet* value) : wallet(value)
    {
        if (!wallet || !vpwallets.empty())
            throw std::runtime_error("Expected one private test wallet");
        vpwallets.push_back(wallet);
    }
    ~VinProducerWalletGuard()
    {
        lottery::SetBakedSeedForTest(false);
        vpwallets.erase(
            std::remove(vpwallets.begin(), vpwallets.end(), wallet),
            vpwallets.end());
    }
};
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

        gArgs.ForceSetArg("-keypool", "8");
        WalletTestingSetup fixture(CBaseChainParams::REGTEST);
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


        {
            VinProducerWalletGuard walletGuard(pwalletMain);
            fPrintToConsole = true;
            fPrintToDebugLog = false;
            std::cout << "DIAGNOSTIC: private production console logging enabled" << std::endl;
            bool keypoolReady = false;
            {
                LOCK(pwalletMain->cs_wallet);
                keypoolReady = pwalletMain->TopUpKeyPool(8);
            }
            check(keypoolReady,
                  "private mock wallet provides the production keypool");
            if (!keypoolReady)
                throw std::runtime_error("Private wallet keypool unavailable");

            lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
            lottery::SetBakedSeedForTest(false);
            const bool refusedBeforePermission =
                !lottery::VinTestProduceOneBlock(locked);
            check(refusedBeforePermission &&
                  chainActive.Tip() == parent &&
                  pcoinsTip->GetBestBlock() == coinsBest,
                  "actual production function refuses an ineligible caller");


            // The seed's wallet identity is separate from its beneficiary.
            CKey productionBeneficiaryKey;
            productionBeneficiaryKey.MakeNewKey(true);
            const CScript productionBeneficiary =
                GetScriptForDestination(
                    productionBeneficiaryKey.GetPubKey().GetID());
            const bool beneficiaryJoined = lottery::GetRegistry().Heartbeat(
                productionBeneficiary, start - 1,
                "seedbeneficiary", 200, true);
            const bool beneficiaryFresh = lottery::GetRegistry().Heartbeat(
                productionBeneficiary, GetTime(),
                "seedbeneficiary", 200, true);
            if (!beneficiaryJoined || !beneficiaryFresh)
                throw std::runtime_error(
                    "Separate beneficiary fixture registration failed");
            std::cout
                << "INFO: separate beneficiary registered before the slot"
                << " and refreshed at the current mock time"
                << std::endl;

            const int64_t productionWall = GetTime();
            lottery::SetBakedSeedForTest(true);
            const bool producedFirst =
                lottery::VinTestProduceOneBlock(locked);
            const uint256 producedFirstHash =
                chainActive.Tip()->GetBlockHash();
            check(producedFirst && chainActive.Height() == 1 &&
                  pcoinsTip->GetBestBlock() == producedFirstHash,
                  "actual wallet-backed producer accepts the first catch-up block");
            if (!producedFirst || chainActive.Height() != 1)
                throw std::runtime_error("First wallet-backed production failed");

            const bool producedSecond =
                lottery::VinTestProduceOneBlock(locked);
            const uint256 producedSecondHash =
                chainActive.Tip()->GetBlockHash();
            check(producedSecond && chainActive.Height() == 2 &&
                  chainActive.Tip()->pprev->GetBlockHash() == producedFirstHash &&
                  pcoinsTip->GetBestBlock() == producedSecondHash,
                  "actual wallet-backed producer extends the first catch-up block");
            if (!producedSecond || chainActive.Height() != 2)
                throw std::runtime_error("Second wallet-backed production failed");

            const bool producedThird =
                lottery::VinTestProduceOneBlock(locked);
            const uint256 producedThirdHash =
                chainActive.Tip()->GetBlockHash();
            check(producedThird && chainActive.Height() == 3 &&
                  chainActive.Tip()->pprev->GetBlockHash() == producedSecondHash &&
                  pcoinsTip->GetBestBlock() == producedThirdHash,
                  "actual wallet-backed producer extends the second catch-up block");
            if (!producedThird || chainActive.Height() != 3)
                throw std::runtime_error("Third wallet-backed production failed");

            const int64_t genesisTime = locked.GenesisBlock().nTime;
            check(GetTime() == productionWall &&
                  chainActive[1]->GetBlockTime() ==
                      lottery::SlotStartTime(1, genesisTime) +
                      lottery::SLOT_SECONDS - 1 &&
                  chainActive[2]->GetBlockTime() ==
                      lottery::SlotStartTime(2, genesisTime) +
                      lottery::SLOT_SECONDS - 1 &&
                  chainActive[3]->GetBlockTime() ==
                      lottery::SlotStartTime(3, genesisTime) +
                      lottery::SLOT_SECONDS - 1 &&
                  chainActive.Tip()->nChainWork ==
                      parent->nChainWork + arith_uint256(3),
                  "actual production catches up three slots under one fixed mock clock");

            lottery::SetBakedSeedForTest(false);
            check(!lottery::VinTestProduceOneBlock(locked) &&
                  chainActive.Height() == 3 &&
                  chainActive.Tip()->GetBlockHash() == producedThirdHash &&
                  pcoinsTip->GetBestBlock() == producedThirdHash,
                  "removing test production permission prevents another block");

            const bool refreshedPayout = lottery::GetRegistry().Heartbeat(
                productionBeneficiary, GetTime(), "seedbeneficiary", 200, true);
            lottery::SetBakedSeedForTest(true);
            const bool producedFourth =
                lottery::VinTestProduceOneBlock(locked);
            check(refreshedPayout && producedFourth &&
                  chainActive.Height() == 4 &&
                  chainActive.Tip()->pprev->GetBlockHash() == producedThirdHash &&
                  pcoinsTip->GetBestBlock() ==
                      chainActive.Tip()->GetBlockHash() &&
                  mempool.size() == 0,
                  "actual producer resumes after permission restoration with refreshed fixture activity");
        }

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
