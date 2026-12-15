#include <functional>
#include "vinrewardchain.h"
#include "vinqpregtest.h"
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



        CBlock first = bootstrap(&registration);
        vinparticipation::Evidence activity;
        activity.genesis = genesis;
        activity.accountId = 100;
        activity.nodeId = qpNode;
        activity.authorizationSequence = pulse.sequence;
        activity.authorizationDigest = vinpulse::Digest(pulse);
        activity.anchorHeight = 1;
        activity.anchorHash = first.GetHash();
        CScript activityScript;
        if (!vinparticipation::Sign(activity, node) ||
            !vinparticipation::MakeEvidenceScript(activity, activityScript))
            throw std::runtime_error("Initial activity preparation failed");
        bootstrap(&activityScript);

        CKey secondNode;
        secondNode.MakeNewKey(true);
        const uint160 secondId = lottery::IdFromScript(
            GetScriptForDestination(secondNode.GetPubKey().GetID()));
        vinpulse::Pulse secondPulse = pulse;
        secondPulse.accountId = 200;
        secondPulse.nodeId = secondId;
        secondPulse.signature.clear();
        CScript secondRegistration;
        if (!issuer.SignCompact(vinpulse::Digest(secondPulse),
                                secondPulse.signature) ||
            !vinpulse::MakeRegistrationScript(
                secondPulse, secondRegistration))
            throw std::runtime_error("Second account registration failed");
        bootstrap(&secondRegistration);

        const std::string secondKeyPath =
            (privateDir / "second-node.key").string();
        const std::string secondKeyText =
            HexStr(secondNode.begin(), secondNode.end()) + "\n";
        const int secondFD = open(secondKeyPath.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (secondFD < 0)
            throw std::runtime_error("Cannot create second fixture key");
        const ssize_t secondWritten =
            write(secondFD, secondKeyText.data(), secondKeyText.size());
        const int secondClosed = close(secondFD);
        if (secondWritten != ssize_t(secondKeyText.size()) || secondClosed)
            throw std::runtime_error("Cannot write second fixture key");

        gArgs.ForceSetArg("-vinqpfreezeheight", "");
        gArgs.ForceSetArg("-vinqpfreezedepth", "1");
        gArgs.ForceSetArg("-vinqpwinnercount", "2");

        auto gate = [&](CBlock candidate) {
            if (!QpNetworkRoundTrip(candidate))
                throw std::runtime_error("Candidate serialization failed");
            CValidationState state;
            LOCK(cs_main);
            const bool valid = vinqpregtest::CheckCandidate(
                candidate, chainActive.Tip(), params, state);
            return std::make_pair(valid, state.GetRejectReason());
        };
        auto buildCandidate = [&]() {
            Attempt attempt = Build(params, payout);
            if (!attempt.value)
                throw std::runtime_error("Rolling-cutoff assembly failed");
            return attempt.value->block;
        };
        auto signForSecond = [&](const CBlock& base) {
            CBlock candidate = QpWithoutProof(base);
            vinproducer::Proof proof;
            proof.genesis = genesis;
            proof.height = chainActive.Height() + 1;
            proof.parent = chainActive.Tip()->GetBlockHash();
            proof.account = 200;
            proof.node = secondId;
            if (!vinproducer::UnsignedCandidate(candidate, proof.candidate) ||
                !vinproducer::Sign(proof, secondNode) ||
                !vinproducer::AttachProof(candidate, proof))
                throw std::runtime_error("Second-account candidate signing failed");
            candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
            candidate.fChecked = false;
            return candidate;
        };

        // Block four includes activity for both accounts, authenticated
        // against their registrations in the accepted parent.
        const CBlockIndex* third = chainActive.Tip();
        activity.anchorHeight = third->nHeight;
        activity.anchorHash = third->GetBlockHash();
        if (!vinparticipation::Sign(activity, node) ||
            !vinparticipation::MakeEvidenceScript(activity, activityScript))
            throw std::runtime_error("Account 100 refresh failed");
        vinparticipation::Evidence secondActivity;
        secondActivity.genesis = genesis;
        secondActivity.accountId = 200;
        secondActivity.nodeId = secondId;
        secondActivity.authorizationSequence = secondPulse.sequence;
        secondActivity.authorizationDigest = vinpulse::Digest(secondPulse);
        secondActivity.anchorHeight = third->nHeight;
        secondActivity.anchorHash = third->GetBlockHash();
        CScript secondActivityScript;
        if (!vinparticipation::Sign(secondActivity, secondNode) ||
            !vinparticipation::MakeEvidenceScript(
                secondActivity, secondActivityScript))
            throw std::runtime_error("Second account activity failed");

        CBlock fourth = QpWithoutProof(buildCandidate());
        QpAppendData(fourth, activityScript);
        QpAppendData(fourth, secondActivityScript);
        fourth.hashMerkleRoot = BlockMerkleRoot(fourth);
        if (!vinqpregtest::FinalizeWallet(fourth, third, params) ||
            !QpSubmit(fourth, params) || chainActive.Height() != 4)
            throw std::runtime_error("Activity block four was not accepted");

        

        gArgs.ForceSetArg("-vinqppayoutheight", "7");
        gArgs.ForceSetArg("-vinqpwinnercount", "2");
        CKey payKeyA, payKeyB, payKeyC;
        payKeyA.MakeNewKey(true);
        payKeyB.MakeNewKey(true);
        payKeyC.MakeNewKey(true);
        const CScript payA = GetScriptForDestination(payKeyA.GetPubKey().GetID());
        const CScript payB = GetScriptForDestination(payKeyB.GetPubKey().GetID());
        const CScript payC = GetScriptForDestination(payKeyC.GetPubKey().GetID());
        auto finalizePayout = [&](CBlock block) {
            if (!vinqpregtest::FinalizeTemplate(
                    block, chainActive.Tip(), params))
                throw std::runtime_error("Payout proof finalization failed");
            return block;
        };
        auto addressScript = [&](vinreward::Record record) {
            CScript script;
            if (!vinreward::Sign(record, issuer) ||
                !vinreward::MakeScript(record, script))
                throw std::runtime_error("Payout address fixture failed");
            return script;
        };
        vinreward::Record addressA;
        addressA.genesis = genesis;
        addressA.account = 100;
        addressA.sequence = 1;
        addressA.effectiveHeight = 1;
        addressA.destination = payA;
        auto addressB = addressA;
        addressB.account = 200;
        addressB.destination = payB;
        CBlock binding = QpWithoutProof(buildCandidate());
        QpAppendData(binding, addressScript(addressA));
        QpAppendData(binding, addressScript(addressB));
        binding = finalizePayout(binding);
        if (!QpSubmit(binding, params) || !QpSubmit(buildCandidate(), params))
            throw std::runtime_error("Payout bootstrap records failed");

        lottery::GetRegistry().Reset();
        lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
        lottery::SetBakedSeedForTest(false);

        auto payments = [&](const CBlock& block) {
            std::vector<CTxOut> result;
            for (const auto& out : block.vtx[0]->vout)
                if (!out.scriptPubKey.empty() && out.scriptPubKey[0] != OP_RETURN)
                    result.push_back(out);
            return result;
        };
        auto paysBoth = [&](const CBlock& block) {
            const auto pays = payments(block);
            return pays.size() == 2 &&
                ((pays[0].scriptPubKey == payA && pays[1].scriptPubKey == payB) ||
                 (pays[0].scriptPubKey == payB && pays[1].scriptPubKey == payA)) &&
                pays[0].nValue + pays[1].nValue ==
                    GetBlockSubsidy(block.nHeight, params.GetConsensus());
        };
        CBlock seventh = buildCandidate();
        bool legacyCommit = false;
        for (const auto& out : seventh.vtx[0]->vout) {
            std::vector<uint160> ids;
            if (lottery::ParseActiveSetCommitment(out.scriptPubKey, ids))
                legacyCommit = true;
        }
        check(paysBoth(seventh) && !legacyCommit,
              "assembler pays both QP accounts without legacy heartbeat commitments");

        auto rotateA = addressA;
        rotateA.sequence = 2;
        rotateA.destination = payC;
        auto disableB = addressB;
        disableB.sequence = 2;
        disableB.enabled = false;
        seventh = QpWithoutProof(seventh);
        QpAppendData(seventh, addressScript(rotateA));
        QpAppendData(seventh, addressScript(disableB));

        // Renew only the actual producing node; this is signed activity,
        // independent of the legacy registry that was reset above.
        vinparticipation::Evidence refreshed;
        refreshed.genesis = genesis;
        refreshed.accountId = 100;
        refreshed.nodeId = qpNode;
        refreshed.authorizationSequence = pulse.sequence;
        refreshed.authorizationDigest = vinpulse::Digest(pulse);
        refreshed.anchorHeight = chainActive.Tip()->nHeight;
        refreshed.anchorHash = chainActive.Tip()->GetBlockHash();
        CScript refreshedScript;
        if (!vinparticipation::Sign(refreshed, *qpNodeKey) ||
            !vinparticipation::MakeEvidenceScript(refreshed, refreshedScript))
            throw std::runtime_error("Payout activity refresh failed");
        QpAppendData(seventh, refreshedScript);
        seventh = finalizePayout(seventh);
        check(paysBoth(seventh),
              "updates inside a block cannot redirect its frozen payouts");
        check(QpSubmit(seventh, params) &&
              chainActive.Tip()->GetBlockHash() == seventh.GetHash(),
              "real receiver accepts the account-bound reward block");

        CBlock eighth = buildCandidate();
        auto changed = [&](const CBlock& base,
                           const std::function<void(CMutableTransaction&)>& edit) {
            CBlock block = QpWithoutProof(base);
            CMutableTransaction coinbase(*block.vtx[0]);
            edit(coinbase);
            block.vtx[0] = MakeTransactionRef(std::move(coinbase));
            return finalizePayout(block);
        };
        check(!QpSubmit(changed(eighth, [&](CMutableTransaction& cb) {
                  for (auto& out : cb.vout)
                      if (out.scriptPubKey == payA) out.scriptPubKey = payout;
              }), params),
              "receiver rejects a producer-signed payout to the wrong wallet");
        check(!QpSubmit(changed(eighth, [&](CMutableTransaction& cb) {
                  ++cb.vout[0].nValue;
                  --cb.vout[1].nValue;
              }), params),
              "receiver rejects an incorrect split even when the total is unchanged");
        check(!QpSubmit(changed(eighth, [&](CMutableTransaction& cb) {
                  cb.vout.emplace_back(0, payout);
              }), params),
              "receiver rejects an extra unauthorized payout output");
        check(!QpSubmit(changed(eighth, [&](CMutableTransaction& cb) {
                  cb.vout[0].nValue += cb.vout[1].nValue;
                  cb.vout.erase(cb.vout.begin() + 1);
              }), params),
              "receiver rejects an omitted selected-account payment");
        check(paysBoth(eighth) && QpSubmit(eighth, params),
              "address changes wait until the frozen cutoff includes their records");

        CBlock ninth = buildCandidate();
        const auto ninthPays = payments(ninth);
        check(ninthPays.size() == 1 && ninthPays[0].scriptPubKey == payC &&
              ninthPays[0].nValue ==
                  GetBlockSubsidy(ninth.nHeight, params.GetConsensus()),
              "advanced cutoff uses the new address and excludes the disabled destination");
        check(!QpSubmit(signForSecond(ninth), params),
              "valid node signature cannot authorize an account excluded from payout selection");

        CKey unauthorized;
        unauthorized.MakeNewKey(true);
        CBlock impostor = QpWithoutProof(ninth);
        vinproducer::Proof impostorProof;
        impostorProof.genesis = genesis;
        impostorProof.height = chainActive.Tip()->nHeight + 1;
        impostorProof.parent = chainActive.Tip()->GetBlockHash();
        impostorProof.account = 100;
        impostorProof.node = lottery::IdFromScript(
            GetScriptForDestination(unauthorized.GetPubKey().GetID()));
        if (!vinproducer::UnsignedCandidate(impostor, impostorProof.candidate) ||
            !vinproducer::Sign(impostorProof, unauthorized) ||
            !vinproducer::AttachProof(impostor, impostorProof))
            throw std::runtime_error("Unauthorized-node proof fixture failed");
        impostor.hashMerkleRoot = BlockMerkleRoot(impostor);
        impostor.fChecked = false;
        check(!QpSubmit(impostor, params),
              "selected account still requires a currently authorized producing node");
        check(QpSubmit(ninth, params) &&
              chainActive.Tip()->GetBlockHash() == ninth.GetHash(),
              "clean account-bound payout connects after rejected candidates");

    } catch (const std::exception& error) {
        gArgs.ForceSetArg("-vinqpenforce", "0");
        qpInitial.reset();
        qpNodeKey = nullptr;
        SetMockTime(0);
        ++failures;
        std::cout << "FAIL: " << error.what() << std::endl;
    }
    std::cout << "CHECKS: " << checks << "\nFAILURES: " << failures << std::endl;
    return checks == 12 && failures == 0 ? 0 : 1;
}
