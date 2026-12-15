#include "vineconomicprofile.h"
#include "base58.h"
#include "streams.h"
#include <univalue.h>
#include <fstream>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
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


// Private exporter parameters only. No network constructor is changed.
class VinDevBootstrapParams : public SlotLockedParams {
public:
    explicit VinDevBootstrapParams(const CChainParams& base)
        : SlotLockedParams(base) {}

    void ConfigureBootstrap(const CPubKey& authority)
    {
        vinQualificationPolicy = vinnetwork::QualificationPolicy();
        vinQualificationPolicy.enabled = true;
        vinQualificationPolicy.activationHeight = 105;
        vinQualificationPolicy.freezeDepth = 1;
        vinQualificationPolicy.evidenceWindow = 5;
        vinQualificationPolicy.maximumAnchorAge = 10;
        vinQualificationPolicy.winnerCount = 2;
        vinQualificationPolicy.issuerPublicKey.assign(
            authority.begin(), authority.end());

        vinEconomicPolicy = vinnetwork::EconomicPolicy();
        vinEconomicPolicy.enabled = true;
        vinEconomicPolicy.payoutActivationHeight = 105;
        vinEconomicPolicy.amountActivationHeight = 121;
        vinEconomicPolicy.burnActivationHeight = 121;
        vinEconomicPolicy.minimumUpdateDelay = 2;
        vinEconomicPolicy.maximumUpdateDelay = 20;
        vinEconomicPolicy.authorityPublicKey.assign(
            authority.begin(), authority.end());
        vinEconomicPolicy.bounds = vineconomics::RegtestBounds();
        vinEconomicPolicy.initialStages = vineconomics::RegtestStages(*this);

        if (!authority.IsFullyValid() ||
            !vinnetwork::ValidQualificationParameters(
                vinQualificationPolicy) ||
            !vinnetwork::ValidEconomicParameters(
                vinEconomicPolicy, vinQualificationPolicy))
            throw std::runtime_error("Invalid private bootstrap profiles");
    }
};

class VinDevSelectedParamsGuard {
    CChainParams saved;
public:
    VinDevSelectedParamsGuard() : saved(GetParams()) {}
    ~VinDevSelectedParamsGuard()
    {
        const_cast<CChainParams&>(GetParams()) = saved;
    }
};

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

        WalletTestingSetup fixture(CBaseChainParams::VINDEV);
        const std::string prefix = fs::canonical(privateDir).string() + "/";
        if (fs::canonical(fixture.pathTemp).string().compare(
                0, prefix.size(), prefix))
            throw std::runtime_error("Fixture outside private directory");
        fPrintToConsole = true;
        fPrintToDebugLog = false;

        VinDevSelectedParamsGuard selectedParamsGuard;
        VinDevBootstrapParams params(GetParams());
        if (params.NetworkIDString() != CBaseChainParams::VINDEV ||
            params.GetConsensus().hashGenesisBlock.GetHex() !=
            "b14b1075e1bdfdfa868cb2501afaf5664bc4dad9ae2aa9e5fc4f26df3a91bd5e")
            throw std::runtime_error("Wrong development genesis");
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




        const fs::path exportDir = privateDir / "exports";
        fs::create_directories(exportDir);
        if (chmod(exportDir.string().c_str(), 0700) != 0)
            throw std::runtime_error("Private export directory permissions failed");
        auto secretFile = [&](const std::string& name, const std::string& value) {
            const std::string path = (exportDir / name).string();
            int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd < 0) throw std::runtime_error("Private fixture file creation failed");
            size_t offset = 0;
            while (offset < value.size()) {
                ssize_t count = write(fd, value.data() + offset, value.size() - offset);
                if (count <= 0) {
                    close(fd);
                    throw std::runtime_error("Private fixture file write failed");
                }
                offset += size_t(count);
            }
            if (close(fd) != 0)
                throw std::runtime_error("Private fixture file close failed");
        };

        CKey ownerA, ownerB, secondNode;
        ownerA.MakeNewKey(true);
        ownerB.MakeNewKey(true);
        secondNode.MakeNewKey(true);
        const CScript payA = GetScriptForDestination(ownerA.GetPubKey().GetID());
        const CScript payB = GetScriptForDestination(ownerB.GetPubKey().GetID());
        secretFile("node.key",
            HexStr(qpNodeKey->begin(), qpNodeKey->end()) + "\n");
        secretFile("funding.wif", CRavenSecret(ownerA).ToString() + "\n");

        gArgs.ForceSetArg("-vinqpenforce", "1");
        gArgs.ForceSetArg("-vinqpidenforce", "0");
        gArgs.ForceSetArg("-vinqpidprecheck", "0");
        gArgs.ForceSetArg("-vinqpactivationheight", "105");
        gArgs.ForceSetArg("-vinqppayoutheight", "105");
        gArgs.ForceSetArg("-vinqpfreezeheight", "");
        gArgs.ForceSetArg("-vinqpfreezedepth", "1");
        gArgs.ForceSetArg("-vinqpcheckpointreplay", "1");
        gArgs.ForceSetArg("-vinqpmaxreplay", "3");
        gArgs.ForceSetArg("-vinqpevidencewindow", "5");
        gArgs.ForceSetArg("-vinqpmaxanchorage", "10");
        gArgs.ForceSetArg("-vinqpwinnercount", "2");
        gArgs.ForceSetArg("-vinqpaccount", "100");
        gArgs.ForceSetArg("-vinqpnodekeyfile", (exportDir / "node.key").string());
        gArgs.ForceSetArg("-vinqpautoproduce", "0");
        gArgs.ForceSetArg("-vinqpautoparticipate", "0");
        const CPubKey issuerPublic = issuer.GetPubKey();
        gArgs.ForceSetArg("-vinqpissuerpubkey",
                         HexStr(issuerPublic.begin(), issuerPublic.end()));

        params.ConfigureBootstrap(issuerPublic);
        const_cast<CChainParams&>(GetParams()) = params;

        // Consensus settings now come from the private shared profiles.
        gArgs.ForceSetArg("-vinqpenforce", "0");
        gArgs.ForceSetArg("-vinqpissuerpubkey", "");
        gArgs.ForceSetArg("-vinqpactivationheight", "");
        gArgs.ForceSetArg("-vinqppayoutheight", "");
        gArgs.ForceSetArg("-vinqpfreezeheight", "");
        gArgs.ForceSetArg("-vinqpfreezedepth", "");
        gArgs.ForceSetArg("-vineconenforce", "0");
        gArgs.ForceSetArg("-vineconauthority", "");
        gArgs.ForceSetArg("-vineconamountheight", "");
        gArgs.ForceSetArg("-vineconburnheight", "");

        pulse.endHeight = 1000;
        auto secondAuthorization = pulse;
        secondAuthorization.accountId = 200;
        secondAuthorization.nodeId = lottery::IdFromScript(
            GetScriptForDestination(secondNode.GetPubKey().GetID()));
        CScript registrationA, registrationB;
        if (!issuer.SignCompact(vinpulse::Digest(pulse), pulse.signature) ||
            !issuer.SignCompact(vinpulse::Digest(secondAuthorization),
                                secondAuthorization.signature) ||
            !vinpulse::MakeRegistrationScript(pulse, registrationA) ||
            !vinpulse::MakeRegistrationScript(secondAuthorization, registrationB))
            throw std::runtime_error("Bootstrap authorization signing failed");

        vinreward::Record addressA;
        addressA.genesis = genesis;
        addressA.account = 100;
        addressA.sequence = 1;
        addressA.effectiveHeight = 1;
        addressA.destination = payA;
        auto addressB = addressA;
        addressB.account = 200;
        addressB.destination = payB;
        CScript addressScriptA, addressScriptB;
        if (!vinreward::Sign(addressA, issuer) ||
            !vinreward::Sign(addressB, issuer) ||
            !vinreward::MakeScript(addressA, addressScriptA) ||
            !vinreward::MakeScript(addressB, addressScriptB))
            throw std::runtime_error("Bootstrap reward-address signing failed");

        lottery::GetRegistry().Reset();
        lottery::GetRegistry().SetLocalXAccount(lottery::XAccount());
        lottery::SetBakedSeedForTest(false);
        const int64_t firstSlot = lottery::SlotStartTime(
            1, params.GenesisBlock().nTime);
        if (!lottery::GetRegistry().Heartbeat(
                payA, firstSlot - 1, "qpbootstrap", 300, true))
            throw std::runtime_error("Private legacy funding setup failed");

        auto exportBlock = [&](const std::string& name, const CBlock& block) {
            CDataStream bytes(SER_NETWORK, 0);
            bytes << block;
            std::ofstream file((exportDir / name).string());
            file << HexStr(bytes.begin(), bytes.end()) << "\n";
            if (!file) throw std::runtime_error("Block export failed");
        };
        UniValue history(UniValue::VARR);
        for (int height = 1; height <= 104; ++height) {
            SetMockTime(lottery::SlotStartTime(
                height, params.GenesisBlock().nTime) + 5);
            if (!lottery::GetRegistry().Heartbeat(
                    payA, GetTime(), "qpbootstrap", 300, true))
                throw std::runtime_error("Funding activity refresh failed");
            Attempt attempt = Build(params, payA);
            if (!attempt.value)
                throw std::runtime_error("Bootstrap assembler failed");
            CBlock block = attempt.value->block;
            if (height == 1) {
                QpAppendData(block, registrationA);
                QpAppendData(block, registrationB);
                QpAppendData(block, addressScriptA);
                QpAppendData(block, addressScriptB);
            }
            if (height == 102) {
                auto addActivity = [&](const vinpulse::Pulse& credential,
                                       const CKey& signer) {
                    vinparticipation::Evidence activity;
                    activity.genesis = genesis;
                    activity.accountId = credential.accountId;
                    activity.nodeId = credential.nodeId;
                    activity.authorizationSequence = credential.sequence;
                    activity.authorizationDigest = vinpulse::Digest(credential);
                    activity.anchorHeight = chainActive.Tip()->nHeight;
                    activity.anchorHash = chainActive.Tip()->GetBlockHash();
                    CScript script;
                    if (!vinparticipation::Sign(activity, signer) ||
                        !vinparticipation::MakeEvidenceScript(activity, script))
                        throw std::runtime_error("Bootstrap activity signing failed");
                    QpAppendData(block, script);
                };
                addActivity(pulse, *qpNodeKey);
                addActivity(secondAuthorization, secondNode);
            }
            FinalizeLikeProducer(block, params);
            if (!ValidateFull(block, params) || !QpSubmit(block, params))
                throw std::runtime_error("Bootstrap block was not accepted");
            const std::string name = "block-" + std::to_string(height) + ".hex";
            exportBlock(name, block);
            UniValue row(UniValue::VOBJ);
            row.pushKV("height", height);
            row.pushKV("hash", block.GetHash().GetHex());
            row.pushKV("file", name);
            history.push_back(row);
        }

        // A correctly signed producer proof must not authorize wrong payment.
        SetMockTime(lottery::SlotStartTime(
            105, params.GenesisBlock().nTime) + 5);
        Attempt next = Build(params, payA);
        if (!next.value)
            throw std::runtime_error("First account-payout template failed");
        CBlock bad = QpWithoutProof(next.value->block);
        CMutableTransaction coinbase(*bad.vtx[0]);
        CKey wrongOwner;
        wrongOwner.MakeNewKey(true);
        coinbase.vout[0].scriptPubKey =
            GetScriptForDestination(wrongOwner.GetPubKey().GetID());
        bad.vtx[0] = MakeTransactionRef(std::move(coinbase));
        if (!vinqpregtest::FinalizeTemplate(
                bad, chainActive.Tip(), params))
            throw std::runtime_error("Wrong-payout proof finalization failed");
        vinproducer::Proof proof;
        uint256 commitment;
        if (!vinproducer::ExtractProof(bad, proof, commitment) ||
            !vinproducer::Verify(proof, genesis, 105,
                                  chainActive.Tip()->GetBlockHash(), commitment))
            throw std::runtime_error("Wrong-payout fixture lacks a valid signature");
        exportBlock("wrong-payout-105.hex", bad);

        UniValue subsidies(UniValue::VOBJ);
        for (int height = 105; height <= 200; ++height)
            subsidies.pushKV(std::to_string(height),
                GetBlockSubsidy(height, params.GetConsensus()));
        UniValue metadata(UniValue::VOBJ);
        metadata.pushKV("network", params.NetworkIDString());
        metadata.pushKV("shared_profiles", true);
        metadata.pushKV("qualification_activation", 105);
        metadata.pushKV("payout_activation", 105);
        metadata.pushKV("amount_activation", 121);
        metadata.pushKV("burn_activation", 121);
        metadata.pushKV("genesis", genesis.GetHex());
        metadata.pushKV("issuer", HexStr(issuerPublic.begin(), issuerPublic.end()));
        metadata.pushKV("node_bytes", HexStr(qpNode.begin(), qpNode.end()));
        metadata.pushKV("script_a", HexStr(payA.begin(), payA.end()));
        metadata.pushKV("script_b", HexStr(payB.begin(), payB.end()));
        metadata.pushKV("clock", lottery::SlotStartTime(
            120, params.GenesisBlock().nTime) + 5);
        metadata.pushKV("height", 104);
        metadata.pushKV("tip", chainActive.Tip()->GetBlockHash().GetHex());
        metadata.pushKV("history", history);
        metadata.pushKV("subsidies", subsidies);
        std::ofstream metadataFile((exportDir / "metadata.json").string());
        metadataFile << metadata.write(2) << "\n";
        if (!metadataFile)
            throw std::runtime_error("Bootstrap metadata export failed");
        std::cout << "EXPORTED BLOCKS: 104" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << "EXPORT FAILURE: " << error.what() << std::endl;
        return 1;
    }
    return 0;
}
