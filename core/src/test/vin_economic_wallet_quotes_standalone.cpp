#include "consensus/tx_verify.h"
#include "vineconomicburn.h"
#include "base58.h"
#include "assets/assets.h"
#include "vinselection.h"
#include "vineconomicchain.h"
#include "vineconomicprofile.h"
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



        gArgs.ForceSetArg("-vinqppayoutheight", "7");
        gArgs.ForceSetArg("-vineconamountheight", "7");
        gArgs.ForceSetArg("-vineconenforce", "1");
        gArgs.ForceSetArg("-vineconauthority", HexStr(issuer.GetPubKey()));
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

        


        const int64_t C=vineconomics::ATOMS_PER_VIN;
        const auto starting=vineconomics::RegtestStages(params);
        auto revised=starting;
        for (auto& stage:revised) {
            stage.values.subsidy=6000*C;
            stage.values.recipients=1;
        }

        CKey ownerA,ownerB;
        ownerA.MakeNewKey(true);
        ownerB.MakeNewKey(true);
        const CScript payA=GetScriptForDestination(ownerA.GetPubKey().GetID());
        const CScript payB=GetScriptForDestination(ownerB.GetPubKey().GetID());

        auto chooseSigner=[&]() {
            vineconomics::Values values;
            bool locked=false;
            if (!vinqpregtest::EconomicValues(
                    chainActive.Tip(),2,params,values,locked))
                throw std::runtime_error("Economic signer context failed");
            const auto selected=vinselection::SelectAccounts(
                std::vector<uint64_t>{100,200},
                QpSeed(chainActive.Tip(),params),int(values.recipients));
            const bool useFirst=std::find(
                selected.begin(),selected.end(),uint64_t(100))!=selected.end();
            gArgs.ForceSetArg("-vinqpaccount",useFirst?"100":"200");
            gArgs.ForceSetArg("-vinqpnodekeyfile",
                useFirst?configuredKeyPath:secondKeyPath);
            qpNodeKey=useFirst?&node:&secondNode;
            qpNode=useFirst?pulse.nodeId:secondId;
        };
        auto buildEconomic=[&]() {
            chooseSigner();
            return buildCandidate();
        };
        auto resign=[&](CBlock block) {
            block.hashMerkleRoot=BlockMerkleRoot(block);
            block.fChecked=false;
            if (!vinqpregtest::FinalizeWallet(
                    block,chainActive.Tip(),params))
                throw std::runtime_error("Economic payout signing failed");
            return block;
        };
        auto submit=[&](CBlock block) {
            if (!QpNetworkRoundTrip(block))
                throw std::runtime_error("Economic payout serialization failed");
            return QpSubmit(block,params);
        };
        auto payments=[](const CBlock& block) {
            std::vector<CTxOut> result;
            for (const auto& output:block.vtx[0]->vout)
                if (!output.scriptPubKey.empty() &&
                    output.scriptPubKey[0]!=OP_RETURN)
                    result.push_back(output);
            return result;
        };
        auto sum=[&](const CBlock& block) {
            CAmount total=0;
            for (const auto& output:payments(block))
                total+=output.nValue;
            return total;
        };
        auto updateScript=[&](vineconomics::Update update) {
            CScript script;
            if (!vineconomics::SignUpdate(update,issuer) ||
                !vineconomics::MakeUpdateScript(update,script))
                throw std::runtime_error("Economic update preparation failed");
            return script;
        };
        auto addressScript=[&](uint64_t account,const CScript& destination) {
            vinreward::Record record;
            record.genesis=genesis;
            record.account=account;
            record.sequence=1;
            record.effectiveHeight=5;
            record.destination=destination;
            CScript script;
            if (!vinreward::Sign(record,issuer) ||
                !vinreward::MakeScript(record,script))
                throw std::runtime_error("Reward address preparation failed");
            return script;
        };


        for (auto& stage:revised)
            stage.values.burns[vineconomics::SUBASSET]=80*C;


        for (auto& stage:revised)
            stage.values.burns[vineconomics::UNIQUE]=4*C;
        gArgs.ForceSetArg("-vineconburnheight","7");
        vineconomics::Update update;
        update.genesis=genesis;
        update.sequence=1;
        update.effectiveHeight=9;
        update.stages=revised;

        CBlock fifth=QpWithoutProof(buildEconomic());
        QpAppendData(fifth,addressScript(100,payA));
        QpAppendData(fifth,addressScript(200,payB));
        QpAppendData(fifth,updateScript(update));
        if (!submit(resign(fifth)))
            throw std::runtime_error("Economic history block five rejected");
        if (!submit(buildEconomic()))
            throw std::runtime_error("Economic history block six rejected");




        auto quote=[&](AssetType type,int count,CTxOut& output) {
            return vinqpregtest::WalletBurnOutput(type,count,output);
        };
        auto expectedOutput=[&](AssetType type,CAmount amount) {
            return CTxOut(amount,GetScriptForDestination(
                DecodeDestination(GetBurnAddress(type))));
        };
        CTxOut output;
        gArgs.ForceSetArg("-vineconburnheight","");
        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,100*C),
              "disabled wallet scheduling retains the inherited amount and address");

        gArgs.ForceSetArg("-vineconburnheight","9");
        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,100*C),
              "wallet quote retains the old burn before activation");

        gArgs.ForceSetArg("-vineconburnheight","7");
        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,100*C),
              "active wallet quoting observes the pending update notice period");

        check(quote(AssetType::UNIQUE,2,output) &&
              output==expectedOutput(AssetType::UNIQUE,10*C),
              "wallet quote calculates the complete bulk issuance burn");

        const CTxOut sentinel(7,CScript()<<OP_TRUE);
        bool invalidSafe=true;
        for (const auto& item :
                std::vector<std::pair<AssetType,int>>{
                    {AssetType::OWNER,1},{AssetType::VOTE,1},
                    {AssetType::SUB,0},{AssetType::SUB,-1}}) {
            output=sentinel;
            invalidSafe=invalidSafe &&
                !quote(item.first,item.second,output) && output==sentinel;
        }
        check(invalidSafe,
              "unsupported types and invalid counts fail without replacing the quote");

        output=sentinel;
        check(!quote(AssetType::SUB,std::numeric_limits<int>::max(),output) &&
              output==sentinel,
              "wallet bulk burn overflow is rejected atomically");

        if (!submit(buildEconomic()) || !submit(buildEconomic()) ||
            chainActive.Height()!=8)
            throw std::runtime_error("Wallet quote boundary preparation failed");

        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,80*C),
              "accepted-height progression changes the wallet quote to 80 VIN");

        check(quote(AssetType::UNIQUE,2,output) &&
              output==expectedOutput(AssetType::UNIQUE,8*C),
              "bulk wallet quote follows its separately scheduled burn");

        CTxOut reissue;
        check(GetBurnAmount(AssetType::SUB)==100*C &&
              quote(AssetType::REISSUE,1,reissue) &&
              reissue==expectedOutput(AssetType::REISSUE,
                                     GetReissueAssetBurnAmount()),
              "wallet quoting preserves legacy getters and unchanged burn categories");

        CKey unrelated;
        unrelated.MakeNewKey(true);
        gArgs.ForceSetArg("-vineconauthority",HexStr(unrelated.GetPubKey()));
        output=sentinel;
        check(!quote(AssetType::SUB,1,output) && output==sentinel,
              "untrusted economic authority cannot replace the wallet quote");

        gArgs.ForceSetArg("-vineconauthority",HexStr(issuer.GetPubKey()));
        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,80*C),
              "restoring trusted policy recovers the correct accepted-tip quote");

        gArgs.ForceSetArg("-vineconburnheight","");
        check(quote(AssetType::SUB,1,output) &&
              output==expectedOutput(AssetType::SUB,100*C),
              "disabling scheduled burns restores legacy wallet quotation");
    } catch (const std::exception& error) {
        ++failures;
        std::cout<<"FAIL: "<<error.what()<<std::endl;
    }
    gArgs.ForceSetArg("-vineconburnheight","");
    gArgs.ForceSetArg("-vineconamountheight","");
    gArgs.ForceSetArg("-vineconenforce","0");
    gArgs.ForceSetArg("-vinqpenforce","0");
    qpInitial.reset();
    qpNodeKey=nullptr;
    SetMockTime(0);
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<std::endl;
    return checks==12 && failures==0 ? 0 : 1;
}
