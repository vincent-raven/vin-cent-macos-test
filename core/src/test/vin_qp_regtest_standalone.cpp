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
        if (argc != 2 || !fs::path(argv[1]).is_absolute())
            throw std::runtime_error("Expected absolute private directory");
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
        check(chainActive.Height() == 3 &&
            vinblocksmith::ReconstructAuthorizationStates(
                parent, *qpInitial, QpDiskReader(params), 64, 2,
                frozen, current) &&
            frozen.SelectBlocksmithAccounts(
                QpSeed(parent, params), 1, selected) &&
            selected.size() == 1 && selected[0] == 100,
            "accepted registration and evidence history selects account 100");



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
        qpBridgeActive = true;
        {
            VinProducerWalletGuard walletGuard(pwalletMain);
            {
                LOCK(pwalletMain->cs_wallet);
                if (!pwalletMain->TopUpKeyPool(8))
                    throw std::runtime_error("Private wallet keypool unavailable");
            }


            // Independent legacy beneficiary: wallet SetLocalScript must
            // not erase the only payout entry. This does not add a QP entry.
            CKey qpLegacyBeneficiaryKey;
            qpLegacyBeneficiaryKey.MakeNewKey(true);
            const CScript qpLegacyBeneficiary =
                GetScriptForDestination(
                    qpLegacyBeneficiaryKey.GetPubKey().GetID());
            if (!lottery::GetRegistry().Heartbeat(
                    qpLegacyBeneficiary, start - 1,
                    "qplegacybeneficiary", 200, true) ||
                !lottery::GetRegistry().Heartbeat(
                    qpLegacyBeneficiary, GetTime(),
                    "qplegacybeneficiary", 200, true))
                throw std::runtime_error(
                    "Separate legacy beneficiary registration failed");
            std::cout
                << "INFO: independent legacy beneficiary established; "
                << "QP account remains 100"
                << std::endl;

            // Legacy permission is explicit test scaffolding.
            // Every resulting block must still pass the temporary QP gate.

            lottery::SetBakedSeedForTest(false);
            lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
            lottery::GetRegistry().SetLocalScript(CScript() << OP_TRUE);
            check(!lottery::MayProduceBlock(),
                "QP regtest production starts without legacy X or seed permission");

            const int64_t fixedClock = GetTime();

            const bool firstProduced =
                lottery::VinTestProduceOneBlock(params);
            check(firstProduced && QpWalletTipValid(params, 4) &&
                qpWalletStrips == 1 && qpWalletSigns == 1,
                "wallet producer signs final contents and connects QP block four");
            if (!QpWalletTipValid(params, 4))
                throw std::runtime_error("First QP wallet block not accepted");
            const uint256 firstHash = chainActive.Tip()->GetBlockHash();

            const bool secondProduced =
                lottery::VinTestProduceOneBlock(params);
            check(secondProduced && QpWalletTipValid(params, 5) &&
                chainActive.Tip()->pprev->GetBlockHash() == firstHash &&
                qpWalletStrips == 2 && qpWalletSigns == 2,
                "wallet producer connects the next QP block under the fixed clock");
            if (!QpWalletTipValid(params, 5))
                throw std::runtime_error("Second QP wallet block not accepted");

            const uint256 beforeBad = chainActive.Tip()->GetBlockHash();
            const unsigned beforeRejects = qpReceiverRejects;
            qpWalletCorrupt = true;
            const bool rawBadResult =
                lottery::VinTestProduceOneBlock(params);
            qpWalletCorrupt = false;
            std::cout << "INFO: altered-block producer return="
                      << rawBadResult << std::endl;
            check(!rawBadResult && chainActive.Height() == 5 &&
                chainActive.Tip()->GetBlockHash() == beforeBad &&
                pcoinsTip->GetBestBlock() == beforeBad &&
                qpReceiverRejects > beforeRejects &&
                qpWalletSigns == 3,
                "producer reports rejection when the receiver rejects a post-signing change");

            const bool recovered =
                lottery::VinTestProduceOneBlock(params);
            check(recovered && QpWalletTipValid(params, 6) &&
                chainActive.Tip()->pprev->GetBlockHash() == beforeBad &&
                qpWalletStrips == 4 && qpWalletSigns == 4 &&
                GetTime() == fixedClock,
                "wallet producer recovers at the rejected height with a fresh proof");
            if (!QpWalletTipValid(params, 6))
                throw std::runtime_error("QP wallet recovery block not accepted");

            check(QpWalletTipValid(params, 6) &&
                lottery::GetRegistry().LocalId() != qpNode &&
                mempool.size() == 0,
                "changing wallet payout keys preserves the authorized QP node identity");

            if (qpWireCopies != 4 || qpLegacyWireZeros != 4)
                throw std::runtime_error(
                    "Expected four legacy network serialization round trips");
            std::cout << "INFO: four wallet submissions crossed serialization "
                      << "with omitted legacy height" << std::endl;

            CBlock acceptedDisk;
            const CBlockIndex* acceptedTip = chainActive.Tip();
            if (!ReadBlockFromDisk(
                    acceptedDisk, acceptedTip, params.GetConsensus()) ||
                !QpBindHeight(acceptedDisk, acceptedTip->pprev))
                throw std::runtime_error("Cannot prepare context rejection fixtures");

            CBlock wrongHeight = QpWithoutProof(acceptedDisk);
            wrongHeight.nHeight = acceptedTip->nHeight + 1;
            vinproducer::Proof wrongHeightProof;
            wrongHeightProof.genesis = genesis;
            wrongHeightProof.height = acceptedTip->nHeight + 1;
            wrongHeightProof.parent = acceptedTip->pprev->GetBlockHash();
            wrongHeightProof.account = 100;
            wrongHeightProof.node = qpNode;
            if (!vinproducer::UnsignedCandidate(
                    wrongHeight, wrongHeightProof.candidate))
                throw std::runtime_error(
                    "Wrong-height unsigned commitment construction failed");
            if (!vinproducer::Sign(wrongHeightProof, node))
                throw std::runtime_error(
                    "Wrong-height proof signing failed");
            if (!vinproducer::AttachProof(wrongHeight, wrongHeightProof))
                throw std::runtime_error(
                    "Wrong-height proof attachment failed");
            wrongHeight.hashMerkleRoot = BlockMerkleRoot(wrongHeight);
            if (!QpNetworkRoundTrip(wrongHeight))
                throw std::runtime_error("Wrong-height serialization failed");
            CValidationState wrongHeightState;
            const unsigned beforeHeightReject = qpReceiverRejects;
            check(!QpCheckForTest(
                      wrongHeight, acceptedTip->pprev, params, wrongHeightState) &&
                wrongHeightState.GetRejectReason() == "bad-vin-qp-producer" &&
                qpReceiverRejects > beforeHeightReject &&
                chainActive.Tip() == acceptedTip,
                "parent-derived height rejects a signed proof for another height");

            CBlock wrongParent = acceptedDisk;
            wrongParent.hashPrevBlock = genesis;
            if (!QpNetworkRoundTrip(wrongParent))
                throw std::runtime_error("Wrong-parent serialization failed");
            CValidationState wrongParentState;
            const unsigned beforeParentReject = qpReceiverRejects;
            check(!QpCheckForTest(
                      wrongParent, acceptedTip->pprev, params, wrongParentState) &&
                wrongParentState.GetRejectReason() == "bad-vin-qp-producer" &&
                qpReceiverRejects > beforeParentReject &&
                chainActive.Tip() == acceptedTip &&
                pcoinsTip->GetBestBlock() == acceptedTip->GetBlockHash(),
                "height binding rejects a serialized candidate with the wrong parent");

            gArgs.ForceSetArg("-vinqpnodekeyfile", "");
            CValidationState publicReceiverState;
            const bool publicReceiverWorks = vinqpregtest::CheckCandidate(
                acceptedDisk, acceptedTip->pprev, params, publicReceiverState);
            CBlock cannotSign = QpWithoutProof(acceptedDisk);
            const bool missingKeyRefused = !vinqpregtest::FinalizeWallet(
                cannotSign, acceptedTip->pprev, params);
            gArgs.ForceSetArg("-vinqpnodekeyfile", configuredKeyPath);
            check(publicReceiverWorks && missingKeyRefused,
                "receiver needs only public policy while signing requires its private key");

            gArgs.ForceSetArg("-vinqpenforce", "0");
            CValidationState disabledState;
            CBlock disabledCopy = wrongParent;
            const bool disabledOK = vinqpregtest::CheckCandidate(
                disabledCopy, acceptedTip->pprev, params, disabledState) &&
                vinqpregtest::FinalizeTemplate(
                    disabledCopy, acceptedTip->pprev, params);
            check(disabledOK &&
                disabledCopy.GetHash() == wrongParent.GetHash() &&
                disabledCopy.nHeight == wrongParent.nHeight &&
                disabledCopy.vtx == wrongParent.vtx,
                "disabled QP gate preserves the legacy path without block mutation");
            gArgs.ForceSetArg("-vinqpenforce", "1");


        }

        gArgs.ForceSetArg("-vinqpenforce", "0");
        qpBridgeActive = false;
        qpInitial.reset();
        qpNodeKey = nullptr;
        lottery::GetRegistry().Reset();
        SetMockTime(0);
    } catch (const std::exception& error) {
        gArgs.ForceSetArg("-vinqpenforce", "0");
        qpBridgeActive = false;
        qpInitial.reset();
        qpNodeKey = nullptr;
        SetMockTime(0);
        ++failures;
        std::cout << "FAIL: " << error.what() << std::endl;
    }
    std::cout << "CHECKS: " << checks << "\nFAILURES: " << failures << std::endl;
    return checks == 11 && failures == 0 ? 0 : 1;
}
