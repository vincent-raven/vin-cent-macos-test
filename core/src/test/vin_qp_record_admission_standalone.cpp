#include "vinparticipationblock.h"
#include "vinparticipationbranch.h"
#include <utility>
namespace lottery { bool MayProduceBlock(); }
#include "vinqpregtest.h"
#include "utilstrencodings.h"
#include <fcntl.h>
#include <unistd.h>
#include "streams.h"
#include "version.h"
#include <limits>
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

#define main VinPreviousFinalizationRegressionMain
#include "test/vin_producer_finalization_standalone.cpp"
#undef main
#include "vinblocksmithreplayvalidator.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "vinparticipationwire.h"
#include "vinpulse.h"
#include "consensus/merkle.h"

static std::unique_ptr<vinparticipation::ReplayState> qpInitial;
static CKey* qpNodeKey = nullptr;
static uint160 qpNode;
static bool qpBridgeActive = false;
static unsigned qpReceiverChecks = 0;
static unsigned qpReceiverRejects = 0;

static vinparticipation::BlockReader QpDiskReader(const CChainParams& params)
{
    return [&params](const CBlockIndex& index, CBlock& block) {
        return ReadBlockFromDisk(block, &index, params.GetConsensus());
    };
}

static uint256 QpSeed(const CBlockIndex* parent, const CChainParams& params)
{
    // Explicit bootstrap test seed; this does not simulate BLS approval.
    return lottery::Seed(parent->GetBlockHash(), lottery::SlotFromHeight(
        parent->nHeight + 1, params.GenesisBlock().nTime));
}

static bool QpBindHeight(CBlock& block, const CBlockIndex* parent)
{
    if (!parent || parent->nHeight < 0 ||
        parent->nHeight == std::numeric_limits<int>::max() ||
        block.hashPrevBlock != parent->GetBlockHash()) return false;
    const uint32_t expected = uint32_t(parent->nHeight + 1);
    if (block.GetBlockTime() < nKAWPOWActivationTime) {
        if (block.nHeight != 0 && block.nHeight != expected) return false;
        block.nHeight = expected;
    } else if (block.nHeight != expected) {
        return false;
    }
    return true;
}

void VinTestQpObservedReceiver(bool valid)
{
    if (gArgs.GetBoolArg("-vinqpenforce", false)) {
        ++qpReceiverChecks;
        if (!valid) ++qpReceiverRejects;
    }
}

bool QpCheckForTest(const CBlock& block, const CBlockIndex* parent,
                   const CChainParams& params, CValidationState& state)
{
    const bool valid = vinqpregtest::CheckCandidate(block, parent, params, state);
    VinTestQpObservedReceiver(valid);
    return valid;
}


static void QpAppendData(CBlock& block, const CScript& script)
{
    CMutableTransaction coinbase(*block.vtx[0]);
    coinbase.vout.push_back(CTxOut(0, script));
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    block.fChecked = false;
}

static CBlock QpWithoutProof(const CBlock& block)
{
    vinproducer::Proof proof;
    uint256 commitment;
    if (!vinproducer::ExtractProof(block, proof, commitment))
        throw std::runtime_error("Cannot strip canonical proof");
    CBlock copy = block;
    CMutableTransaction coinbase(*copy.vtx[0]);
    coinbase.vout.pop_back();
    copy.vtx[0] = MakeTransactionRef(std::move(coinbase));
    copy.hashMerkleRoot = BlockMerkleRoot(copy);
    copy.fChecked = false;
    return copy;
}

static bool QpSubmit(const CBlock& block, const CChainParams& params)
{
    CBlock fresh = block;
    fresh.fChecked = false;
    const uint256 hash = fresh.GetHash();
    const bool processed = ProcessNewBlock(
        params, std::make_shared<const CBlock>(fresh), true, nullptr);

    LOCK(cs_main);
    const auto found = mapBlockIndex.find(hash);
    const CBlockIndex* index =
        found == mapBlockIndex.end() ? nullptr : found->second;
    const bool failed = index && (index->nStatus & BLOCK_FAILED_MASK);
    const bool scriptValid = index && index->IsValid(BLOCK_VALID_SCRIPTS);
    const bool active = index && chainActive.Contains(index);
    std::cout << "INFO: submission processed=" << processed
              << " failed=" << failed
              << " script-valid=" << scriptValid
              << " active=" << active << std::endl;
    return processed && !failed && scriptValid && active;
}


static unsigned qpWalletStrips = 0;
static unsigned qpWalletSigns = 0;
static bool qpWalletCorrupt = false;

void VinTestQpObservedWalletPrepare()
{
    if (gArgs.GetBoolArg("-vinqpenforce", false)) ++qpWalletStrips;
}

static unsigned qpWireCopies = 0;
static unsigned qpLegacyWireZeros = 0;

static bool QpNetworkRoundTrip(CBlock& block)
{
    const uint256 hash = block.GetHash();
    const bool legacy = block.GetBlockTime() < nKAWPOWActivationTime;
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << block;
    CBlock received;
    stream >> received;
    if (!stream.empty() || received.GetHash() != hash) return false;
    ++qpWireCopies;
    if (legacy && received.nHeight == 0) ++qpLegacyWireZeros;
    block = std::move(received);
    return true;
}

bool VinTestQpObservedWalletFinal(CBlock& block)
{
    if (!gArgs.GetBoolArg("-vinqpenforce", false)) return true;
    ++qpWalletSigns;
    if (qpWalletCorrupt) {
        CMutableTransaction changedCoinbase(*block.vtx[0]);
        changedCoinbase.vin[0].scriptSig << OP_0;
        block.vtx[0] = MakeTransactionRef(std::move(changedCoinbase));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.fChecked = false;
    }
    return QpNetworkRoundTrip(block);
}

static bool QpWalletTipValid(const CChainParams& params, int height)
{
    LOCK(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    if (!tip || tip->nHeight != height ||
        !tip->IsValid(BLOCK_VALID_SCRIPTS) ||
        pcoinsTip->GetBestBlock() != tip->GetBlockHash()) return false;
    CBlock block;
    vinproducer::Proof proof;
    uint256 commitment;
    return ReadBlockFromDisk(block, tip, params.GetConsensus()) &&
        QpBindHeight(block, tip->pprev) &&
        vinproducer::ExtractProof(block, proof, commitment) &&
        proof.account == 100 && proof.node == qpNode &&
        vinproducer::Verify(proof, params.GetConsensus().hashGenesisBlock,
                            height, tip->pprev->GetBlockHash(), commitment);
}

int main(int argc, char** argv)
{
    int checks = 0, failures = 0;
    auto check = [&](bool ok, const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout << (ok ? "PASS: " : "FAIL: ") << label << std::endl;
    };
    try {
        if (argc != 3 || !fs::path(argv[1]).is_absolute())
            throw std::runtime_error("Expected absolute private directory");
        const bool corrected = std::string(argv[2]) == "corrected";
        const fs::path privateDir(argv[1]);
        gArgs.ForceSetArg("-datadir", privateDir.string());
        gArgs.ForceSetArg("-listen", "0");
        gArgs.ForceSetArg("-dnsseed", "0");
        gArgs.ForceSetArg("-discover", "0");
        gArgs.ForceSetArg("-server", "0");
        ClearDatadirCache();

        WalletTestingSetup fixture(CBaseChainParams::REGTEST);
        const std::string prefix = fs::canonical(privateDir).string() + "/";
        if (fs::canonical(fixture.pathTemp).string().compare(
                0, prefix.size(), prefix))
            throw std::runtime_error("Fixture outside private directory");
        fPrintToConsole = true;
        fPrintToDebugLog = false;

        SlotLockedParams params(GetParams());
        const uint256 genesis = params.GetConsensus().hashGenesisBlock;
        const int64_t start = lottery::SlotStartTime(
            1, params.GenesisBlock().nTime);
        SetMockTime(start + 605);

        CKey issuer, node;
        issuer.MakeNewKey(true);
        node.MakeNewKey(true);
        const CScript payout = GetScriptForDestination(node.GetPubKey().GetID());
        qpNode = lottery::IdFromScript(payout);
        qpNodeKey = &node;
        qpInitial.reset(new vinparticipation::ReplayState(
            genesis, issuer.GetPubKey(), 5, 10));
        const std::string configuredKeyPath =
            (privateDir / "qp-node.key").string();
        const std::string keyText = HexStr(node.begin(), node.end()) + "\n";
        const int keyFD = open(configuredKeyPath.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (keyFD < 0)
            throw std::runtime_error("Cannot create private fixture signing key");
        const ssize_t written = write(keyFD, keyText.data(), keyText.size());
        const int closed = close(keyFD);
        if (written != ssize_t(keyText.size()) || closed != 0)
            throw std::runtime_error("Cannot write private fixture signing key");

        gArgs.ForceSetArg("-vinqpissuerpubkey", HexStr(issuer.GetPubKey()));
        gArgs.ForceSetArg("-vinqpactivationheight", "4");
        gArgs.ForceSetArg("-vinqpfreezeheight", "2");
        gArgs.ForceSetArg("-vinqpmaxreplay", "64");
        gArgs.ForceSetArg("-vinqpevidencewindow", "5");
        gArgs.ForceSetArg("-vinqpmaxanchorage", "10");
        gArgs.ForceSetArg("-vinqpwinnercount", "1");
        gArgs.ForceSetArg("-vinqpaccount", "100");
        gArgs.ForceSetArg("-vinqpnodekeyfile", configuredKeyPath);
        gArgs.ForceSetArg("-vinqpenforce", "1");
        gArgs.ForceSetArg("-vinqpidenforce", "0");
        gArgs.ForceSetArg("-vinqpidprecheck", "0");
        gArgs.ForceSetArg("-vinqpautoproduce", "0");


        lottery::GetRegistry().Reset();
        lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
        lottery::SetBakedSeedForTest(false);
        if (!lottery::GetRegistry().Heartbeat(
                payout, start - 1, "qpbridge", 100, true) ||
            !lottery::GetRegistry().Heartbeat(
                payout, GetTime(), "qpbridge", 100, true))
            throw std::runtime_error("Legacy payout fixture unavailable");

        auto bootstrap = [&](const CScript* data) {
            Attempt result = Build(params, payout);
            if (!result.value)
                throw std::runtime_error("Bootstrap assembly failed");
            CBlock block = result.value->block;
            if (data) QpAppendData(block, *data);
            FinalizeLikeProducer(block, params);
            if (!ValidateFull(block, params) || !QpSubmit(block, params) ||
                chainActive.Tip()->GetBlockHash() != block.GetHash())
                throw std::runtime_error("Bootstrap block not accepted");
            return block;
        };

        vinpulse::Pulse pulse;
        pulse.genesis = genesis;
        pulse.accountId = 100;
        pulse.nodeId = qpNode;
        pulse.enabled = true;
        pulse.startHeight = 1;
        pulse.endHeight = 100;
        pulse.sequence = 1;
        CScript registration;
        if (!issuer.SignCompact(vinpulse::Digest(pulse), pulse.signature) ||
            !vinpulse::Verify(pulse, genesis, issuer.GetPubKey()) ||
            !vinpulse::MakeRegistrationScript(pulse, registration))
            throw std::runtime_error("Signed registration preparation failed");


        auto evaluate = [&](CBlock candidate) {
            if (!QpNetworkRoundTrip(candidate))
                throw std::runtime_error("Candidate serialization failed");
            CValidationState state;
            LOCK(cs_main);
            const bool valid = vinqpregtest::CheckCandidate(
                candidate, chainActive.Tip(), params, state);
            return std::make_pair(valid, state.GetRejectReason());
        };
        auto expectRecordRejection = [&](const CBlock& candidate,
                                         const char* originalLabel,
                                         const char* correctedLabel) {
            const auto result = evaluate(candidate);
            check(result.first == !corrected &&
                  (!corrected || result.second == "bad-vin-qp-records"),
                  corrected ? correctedLabel : originalLabel);
        };
        auto preCandidate = [&](const CScript& script) {
            Attempt attempt = Build(params, payout);
            if (!attempt.value)
                throw std::runtime_error("Preactivation assembly failed");
            CBlock candidate = attempt.value->block;
            QpAppendData(candidate, script);
            FinalizeLikeProducer(candidate, params);
            return candidate;
        };

        check(evaluate(preCandidate(registration)).first,
              "valid signed registration passes before producer activation");

        vinpulse::Pulse forged = pulse;
        forged.sequence = 2;
        if (!issuer.SignCompact(vinpulse::Digest(forged), forged.signature))
            throw std::runtime_error("Forged-record fixture signing failed");
        forged.signature[10] ^= 1;
        CScript forgedScript;
        if (vinpulse::Verify(forged, genesis, issuer.GetPubKey()) ||
            !vinpulse::MakeRegistrationScript(forged, forgedScript))
            throw std::runtime_error("Forged registration fixture invalid");
        expectRecordRejection(preCandidate(forgedScript),
            "original accepts forged registration before activation: gap reproduced",
            "corrected rejects forged registration before activation");

        CScript malformed;
        malformed << OP_RETURN <<
            std::vector<unsigned char>{'V', 'I', 'N', 'E', 1};
        expectRecordRejection(preCandidate(malformed),
            "original accepts malformed VINE before activation: gap reproduced",
            "corrected rejects malformed VINE before activation");

        CBlock first = bootstrap(&registration);
        vinparticipation::Evidence evidence;
        evidence.genesis = genesis;
        evidence.accountId = 100;
        evidence.nodeId = qpNode;
        evidence.authorizationSequence = pulse.sequence;
        evidence.authorizationDigest = vinpulse::Digest(pulse);
        evidence.anchorHeight = 1;
        evidence.anchorHash = first.GetHash();
        CScript evidenceScript;
        if (!vinparticipation::Sign(evidence, node) ||
            !vinparticipation::MakeEvidenceScript(evidence, evidenceScript))
            throw std::runtime_error("Signed participation preparation failed");
        bootstrap(&evidenceScript);
        bootstrap(nullptr);

        const CBlockIndex* parent = chainActive.Tip();

        vinparticipation::ReplayState frozen = *qpInitial, current = *qpInitial;
        std::vector<uint64_t> selected;
        check(vinblocksmith::ReconstructAuthorizationStates(
                  parent, *qpInitial, QpDiskReader(params), 64, 2,
                  frozen, current) &&
              frozen.SelectBlocksmithAccounts(
                  QpSeed(parent, params), 1, selected) &&
              selected.size() == 1 && selected[0] == 100,
              "authenticated bootstrap history preserves account selection");

        Attempt attempt = Build(params, payout);
        if (!attempt.value)
            throw std::runtime_error("Authorized candidate assembly failed");
        const CBlock clean = attempt.value->block;
        check(evaluate(clean).first,
              "authorized candidate without new records remains valid");

        auto withRecord = [&](const CScript& script) {
            CBlock candidate = QpWithoutProof(clean);
            QpAppendData(candidate, script);
            candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
            if (!vinqpregtest::FinalizeWallet(candidate, parent, params))
                throw std::runtime_error("Candidate producer re-signing failed");
            return candidate;
        };

        vinparticipation::Evidence fresh = evidence;
        fresh.anchorHeight = parent->nHeight;
        fresh.anchorHash = parent->GetBlockHash();
        CScript freshScript;
        if (!vinparticipation::Sign(fresh, node) ||
            !vinparticipation::MakeEvidenceScript(fresh, freshScript))
            throw std::runtime_error("Fresh evidence construction failed");
        check(evaluate(withRecord(freshScript)).first,
              "authorized candidate with valid new participation remains valid");

        const CBlock poisoned = withRecord(forgedScript);
        expectRecordRejection(poisoned,
            "original accepts forged record in authorized candidate: gap reproduced",
            "corrected rejects forged record in authorized candidate");
        expectRecordRejection(withRecord(malformed),
            "original accepts malformed VINE in authorized candidate: gap reproduced",
            "corrected rejects malformed VINE in authorized candidate");

        vinparticipation::Evidence wrongAnchor = fresh;
        wrongAnchor.anchorHash = genesis;
        CScript wrongAnchorScript;
        if (!vinparticipation::Sign(wrongAnchor, node) ||
            !vinparticipation::MakeEvidenceScript(wrongAnchor, wrongAnchorScript))
            throw std::runtime_error("Wrong-anchor fixture construction failed");
        expectRecordRejection(withRecord(wrongAnchorScript),
            "original accepts signed evidence with wrong ancestry: gap reproduced",
            "corrected rejects signed evidence with wrong ancestry");

        const uint256 before = chainActive.Tip()->GetBlockHash();
        const bool poisonedAccepted = QpSubmit(poisoned, params);
        if (corrected) {
            const bool unchanged = !poisonedAccepted &&
                chainActive.Height() == 3 &&
                chainActive.Tip()->GetBlockHash() == before &&
                pcoinsTip->GetBestBlock() == before;
            const bool recovered = unchanged && QpSubmit(clean, params);
            check(recovered && chainActive.Height() == 4 &&
                  pcoinsTip->GetBestBlock() == clean.GetHash(),
                  "real corrected receiver rejects poisoned block and accepts clean replacement");
        } else {
            vinparticipation::ReplayState replay = *qpInitial;
            const bool replayed = vinparticipation::ReconstructParentBranch(
                chainActive.Tip(), *qpInitial, QpDiskReader(params), 64, replay);
            check(poisonedAccepted && chainActive.Height() == 4 && !replayed,
                  "real original receiver accepts forged record and subsequent replay fails");
        }

        gArgs.ForceSetArg("-vinqpenforce", "0");
        qpInitial.reset();
        qpNodeKey = nullptr;
        lottery::GetRegistry().Reset();
        SetMockTime(0);
    } catch (const std::exception& error) {
        gArgs.ForceSetArg("-vinqpenforce", "0");
        qpInitial.reset();
        qpNodeKey = nullptr;
        SetMockTime(0);
        ++failures;
        std::cout << "FAIL: " << error.what() << std::endl;
    }
    std::cout << "CHECKS: " << checks << "\nFAILURES: " << failures << std::endl;
    return checks == 10 && failures == 0 ? 0 : 1;
}
