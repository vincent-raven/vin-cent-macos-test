#include "core_io.h"
#include "rpc/server.h"
#include "rpc/protocol.h"
#include <univalue.h>
#include "keystore.h"
#include "script/sign.h"
#include "script/interpreter.h"
#include "assets/assettypes.h"
#include "coins.h"
#include "wallet/coincontrol.h"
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

struct PrivateReissueCacheGuard {
    using Cache=CLRUCache<std::string,CDatabasedAssetData>;
    Cache* previous;
    std::unique_ptr<Cache> owned;
    PrivateReissueCacheGuard() : previous(passetsCache)
    {
        if (!previous) {
            owned.reset(new Cache(128));
            passetsCache=owned.get();
        }
    }
    ~PrivateReissueCacheGuard()
    {
        passetsCache=previous;
    }
};


UniValue sendrawtransaction(const JSONRPCRequest& request);

struct PrivateWalletSelectionGuard {
    CWallet* previous;
    std::vector<CWallet*> wallets;
    PrivateWalletSelectionGuard() :
        previous(pwalletMain),wallets(vpwallets)
    {
        vpwallets.clear();
        pwalletMain=nullptr;
    }
    ~PrivateWalletSelectionGuard()
    {
        pwalletMain=previous;
        vpwallets=wallets;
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

        WalletTestingSetup fixture(CBaseChainParams::REGTEST);
        PrivateReissueCacheGuard metadataCache;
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
        for (auto& stage:revised)
            stage.values.burns[vineconomics::REISSUE]=70*C;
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




        // Explicitly seeded private wallet/UTXO state, not a mined
        // funding history or a production root-assignment test.
        VinProducerWalletGuard walletGuard(pwalletMain);
        std::map<std::string,std::pair<COutPoint,COutPoint>> funds;
        const std::vector<std::string> roots={
            "ECONW","ECONU","ECONR/SUB"
        };
        {
            LOCK2(cs_main,pwalletMain->cs_wallet);
            if (!AreAssetsDeployed() || !GetCurrentAssetCache() ||
                !pwalletMain->AddKeyPubKey(ownerA,ownerA.GetPubKey()))
                throw std::runtime_error("Private wallet setup unavailable");

            CMutableTransaction funding;
            funding.vin.emplace_back(COutPoint(uint256S("f00d"),0));
            for (const auto& name:roots) {
                funding.vout.emplace_back(500*C,payA);
                CScript ownerScript=payA;
                CAssetTransfer ownership(name+"!",OWNER_ASSET_AMOUNT);
                ownership.ConstructTransaction(ownerScript);
                funding.vout.emplace_back(0,ownerScript);
            }
            const CTransactionRef fundingRef=MakeTransactionRef(funding);
            for (size_t i=0;i<roots.size();++i) {
                const std::string& name=roots[i];
                const COutPoint native(fundingRef->GetHash(),2*i);
                const COutPoint owner(fundingRef->GetHash(),2*i+1);
                pcoinsTip->AddCoin(native,
                    Coin(funding.vout[2*i],1,false),false);
                pcoinsTip->AddCoin(owner,
                    Coin(funding.vout[2*i+1],1,false),false);
                CNewAsset asset(name,COIN,0,1,0,"");
                const std::string address=EncodeDestination(
                    ownerA.GetPubKey().GetID());
                if (!GetCurrentAssetCache()->AddNewAsset(
                        asset,address,1,first.GetHash()) ||
                    !GetCurrentAssetCache()->AddOwnerAsset(name+"!",address))
                    throw std::runtime_error("Parent asset setup failed");
                funds.emplace(name,std::make_pair(native,owner));
            }

            CWalletTx record(pwalletMain,fundingRef);
            record.SetMerkleBranch(chainActive.Tip(),1);
            if (!pwalletMain->AddToWallet(record,false))
                throw std::runtime_error("Private funding record setup failed");
            pwalletMain->MarkDirty();
        }

        bool ownersReady=true;
        for (const auto& name:roots) {
            CAmount balance=0;
            ownersReady=ownersReady &&
                GetMyAssetBalance(name+"!",balance,1) &&
                balance==OWNER_ASSET_AMOUNT;
        }
        if (!ownersReady || pwalletMain->GetBalance()<1500*C)
            throw std::runtime_error("Private wallet funding unavailable");

        struct Built {
            bool ok=false;
            CTransactionRef tx;
            CAmount fee=0;
            std::string reason;
        };
        auto controlFor=[&](const std::string& name) {
            CCoinControl control;
            control.destChange=ownerA.GetPubKey().GetID();
            control.m_feerate=CFeeRate(C/10);
            control.Select(funds.at(name).first);
            control.SelectAsset(funds.at(name).second);
            return control;
        };
        const std::string receiving=EncodeDestination(
            ownerA.GetPubKey().GetID());

        auto createIssue=[&](const std::string& root,bool unique) {
            Built result;
            auto control=controlFor(root);
            CWalletTx walletTx(pwalletMain, MakeTransactionRef());
            CReserveKey reserve(pwalletMain);
            std::pair<int,std::string> error;
            std::vector<CNewAsset> assets;
            if (unique) {
                assets.emplace_back(root+"#ONE",COIN,0,0,0,"");
                assets.emplace_back(root+"#TWO",COIN,0,0,0,"");
            } else {
                assets.emplace_back(root+"/SUB",COIN,0,1,0,"");
            }
            result.ok=CreateAssetTransaction(
                pwalletMain,control,assets,receiving,error,
                walletTx,reserve,result.fee);
            if (result.ok) result.tx=walletTx.tx;
            result.reason=error.second;
            std::cout<<"INFO: wallet issue "<<root
                     <<" created="<<result.ok<<" fee="<<result.fee
                     <<" error="<<error.second<<std::endl;
            return result;
        };
        auto createReissue=[&]() {
            Built result;
            auto control=controlFor("ECONR/SUB");
            CWalletTx walletTx(pwalletMain, MakeTransactionRef());
            CReserveKey reserve(pwalletMain);
            std::pair<int,std::string> error;
            CReissueAsset asset("ECONR/SUB",COIN,-1,1,"");
            result.ok=CreateReissueAssetTransaction(
                pwalletMain,control,asset,receiving,error,
                walletTx,reserve,result.fee);
            if (result.ok) result.tx=walletTx.tx;
            result.reason=error.second;
            std::cout<<"INFO: wallet reissue created="<<result.ok
                     <<" fee="<<result.fee
                     <<" error="<<error.second<<std::endl;
            return result;
        };
        auto burns=[&](const Built& built,AssetType type,CAmount amount) {
            if (!built.ok || !built.tx) return false;
            const CScript script=GetScriptForDestination(
                DecodeDestination(GetBurnAddress(type)));
            size_t count=0;
            for (const auto& output:built.tx->vout)
                if (output.scriptPubKey==script && output.nValue==amount)
                    ++count;
            return count==1;
        };

        size_t walletTransactions=0;
        {
            LOCK(pwalletMain->cs_wallet);
            walletTransactions=pwalletMain->mapWallet.size();
        }


        struct Reply {
            bool ok=false;
            int code=0;
            std::string value;
        };
        auto rpc=[&](const CTransactionRef& tx) {
            if (!tx)
                throw std::runtime_error("RPC probe has no transaction");
            JSONRPCRequest request;
            request.strMethod="sendrawtransaction";
            request.params=UniValue(UniValue::VARR);
            request.params.push_back(EncodeHexTx(*tx));

            // Build a VBOOL explicitly, avoiding implicit numeric conversion.
            UniValue allowHighFees;
            allowHighFees.setBool(false);
            request.params.push_back(allowHighFees);

            Reply reply;
            try {
                const UniValue result=sendrawtransaction(request);
                reply.ok=true;
                reply.value=result.get_str();
            } catch (const UniValue& error) {
                reply.code=error["code"].get_int();
                reply.value=error["message"].get_str();
            }
            std::cout<<"INFO: sendrawtransaction accepted="<<reply.ok
                     <<" code="<<reply.code
                     <<" result="<<reply.value<<std::endl;
            return reply;
        };
        auto pending=[&](const CTransactionRef& tx) {
            LOCK(cs_main);
            return tx && mempool.exists(tx->GetHash());
        };

        gArgs.ForceSetArg("-vinassetownerpolicy","1");
        const Built oldSub=createIssue("ECONW",false);
        if (!oldSub.ok || !oldSub.tx)
            throw std::runtime_error("Signed RPC fixture preparation failed");
        gArgs.ForceSetArg("-vinassetownerpolicy","0");
        const Reply defaultGate=rpc(oldSub.tx);
        check(!defaultGate.ok &&
              defaultGate.value.find("Sign in with X required")!=std::string::npos &&
              !pending(oldSub.tx),
              "default raw-transaction RPC retains the inherited X-session gate");

        gArgs.ForceSetArg("-vinassetownerpolicy","1");
        CMutableTransaction rootProbe(*oldSub.tx);
        CNewAsset rootAsset("ECONBAD",COIN,0,1,0,"");
        CScript rootOwner=payA,rootScript=payA;
        rootAsset.ConstructOwnerTransaction(rootOwner);
        rootAsset.ConstructTransaction(rootScript);
        rootProbe.vout[rootProbe.vout.size()-2]=CTxOut(0,rootOwner);
        rootProbe.vout.back()=CTxOut(0,rootScript);
        const Reply rootReply=rpc(MakeTransactionRef(rootProbe));
        check(!rootReply.ok &&
              rootReply.value.find("Users cannot create main assets")!=std::string::npos,
              "opt-in RPC still rejects ordinary root creation without assignment");

        CMutableTransaction missingOwner(*oldSub.tx);
        {
            LOCK(cs_main);
            auto ownerInput=std::find_if(
                missingOwner.vin.begin(),missingOwner.vin.end(),
                [&](const CTxIn& input) {
                    const Coin& coin=pcoinsTip->AccessCoin(input.prevout);
                    CAssetTransfer transfer;
                    std::string address;
                    return !coin.IsSpent() &&
                        TransferAssetFromScript(
                            coin.out.scriptPubKey,transfer,address) &&
                        transfer.strName=="ECONW!";
                });
            if (ownerInput==missingOwner.vin.end())
                throw std::runtime_error("Owner input probe boundary changed");
            missingOwner.vin.erase(ownerInput);
            CBasicKeyStore keys;
            if (!keys.AddKey(ownerA))
                throw std::runtime_error("Private signing key unavailable");
            for (unsigned i=0;i<missingOwner.vin.size();++i) {
                const Coin& coin=pcoinsTip->AccessCoin(
                    missingOwner.vin[i].prevout);
                missingOwner.vin[i].scriptSig.clear();
                if (!SignSignature(keys,coin.out.scriptPubKey,
                                   missingOwner,i,coin.out.nValue,SIGHASH_ALL))
                    throw std::runtime_error("Ownership probe signing failed");
            }
        }
        const Reply ownerReply=rpc(MakeTransactionRef(missingOwner));
        check(!ownerReply.ok && ownerReply.code==RPC_TRANSACTION_REJECTED &&
              (ownerReply.value.find("bad-tx-inputs-outputs-mismatch")!=std::string::npos ||
               ownerReply.value.find(
                   "bad-tx-asset-inputs-size-does-not-match-outputs-size")!=std::string::npos),
              "actual RPC rejects issuance without spending the parent ownership token");

        CMutableTransaction badSignature(*oldSub.tx);
        badSignature.vin[0].scriptSig=CScript()<<OP_0;
        const auto badSignatureRef=MakeTransactionRef(badSignature);
        const Reply signatureReply=rpc(badSignatureRef);
        check(!signatureReply.ok &&
              signatureReply.code==RPC_TRANSACTION_REJECTED &&
              signatureReply.value.find("script-verify")!=std::string::npos &&
              !pending(badSignatureRef),
              "actual RPC rejects an invalid input signature in owner-token mode");

        if (!submit(buildEconomic()) || !submit(buildEconomic()) ||
            chainActive.Height()!=8)
            throw std::runtime_error("RPC burn boundary preparation failed");

        const Reply obsolete=rpc(oldSub.tx);
        check(!obsolete.ok &&
              obsolete.value.find("bad-txns-issue-burn-not-found")!=std::string::npos &&
              !pending(oldSub.tx),
              "actual RPC rejects the obsolete burn after accepted-height activation");

        const Built freshSub=createIssue("ECONW",false);
        const Built freshUnique=createIssue("ECONU",true);
        const Built freshReissue=createReissue();
        if (!freshSub.ok || !freshUnique.ok || !freshReissue.ok)
            throw std::runtime_error("Wallet RPC transaction preparation failed");

        Reply subReply;
        {
            PrivateWalletSelectionGuard noSelectedWallet;
            subReply=rpc(freshSub.tx);
        }
        check(subReply.ok &&
              subReply.value==freshSub.tx->GetHash().GetHex() &&
              pending(freshSub.tx),
              "RPC accepts already-signed subasset issuance with no active wallet selected");

        const Reply uniqueReply=rpc(freshUnique.tx);
        check(uniqueReply.ok &&
              uniqueReply.value==freshUnique.tx->GetHash().GetHex() &&
              pending(freshUnique.tx),
              "actual RPC admits signed bulk unique issuance at its scheduled burn");

        const Reply reissueReply=rpc(freshReissue.tx);
        check(reissueReply.ok &&
              reissueReply.value==freshReissue.tx->GetHash().GetHex() &&
              pending(freshReissue.tx),
              "actual RPC admits signed reissuance at its scheduled burn");

        const size_t poolSize=mempool.size();
        const Reply duplicate=rpc(freshSub.tx);
        check(duplicate.ok && duplicate.value==subReply.value &&
              mempool.size()==poolSize,
              "duplicate RPC submission returns the same transaction without duplication");

        const CBlock candidate=buildEconomic();
        auto included=[&](const Built& built) {
            return std::any_of(candidate.vtx.begin(),candidate.vtx.end(),
                [&](const CTransactionRef& tx) {
                    return tx->GetHash()==built.tx->GetHash();
                });
        };
        check(included(freshSub) && included(freshUnique) &&
              included(freshReissue),
              "assembler includes all three RPC-submitted asset transactions");

        const bool connected=submit(candidate);
        bool confirmed=connected && chainActive.Height()==9;
        {
            LOCK(cs_main);
            CNewAsset sub,one,two,reissued;
            CAssetsCache* cache=GetCurrentAssetCache();
            confirmed=confirmed &&
                pcoinsTip->GetBestBlock()==candidate.GetHash() &&
                cache->GetAssetMetaDataIfExists("ECONW/SUB",sub) &&
                cache->GetAssetMetaDataIfExists("ECONU#ONE",one) &&
                cache->GetAssetMetaDataIfExists("ECONU#TWO",two) &&
                cache->GetAssetMetaDataIfExists("ECONR/SUB",reissued) &&
                reissued.nAmount==2*COIN;
            for (const auto& item:funds)
                confirmed=confirmed &&
                    !pcoinsTip->HaveCoin(item.second.first) &&
                    !pcoinsTip->HaveCoin(item.second.second);
        }
        check(confirmed &&
              sum(candidate)==6000*C+freshSub.fee+
                              freshUnique.fee+freshReissue.fee,
              "receiver confirms RPC submissions with exact asset and fee accounting");
    } catch (const std::exception& error) {
        ++failures;
        std::cout<<"FAIL: "<<error.what()<<std::endl;
    }
    gArgs.ForceSetArg("-vinassetownerpolicy","0");
    gArgs.ForceSetArg("-vineconburnheight","");
    gArgs.ForceSetArg("-vineconamountheight","");
    gArgs.ForceSetArg("-vineconenforce","0");
    gArgs.ForceSetArg("-vinqpenforce","0");
    qpInitial.reset();
    qpNodeKey=nullptr;
    SetMockTime(0);
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<std::endl;
    return checks==11 && failures==0 ? 0 : 1;
}
