#include "coins.h"
#include "keystore.h"
#include "script/sign.h"
#include "script/interpreter.h"
#include "hash.h"
#include <map>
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




        // Seed funding and pre-existing parent ownership only in this
        // private fixture. Admission and block connection remain unchanged.
        CBasicKeyStore keys;
        if (!keys.AddKey(ownerA))
            throw std::runtime_error("Private signing key setup failed");
        const CAmount funding=500*C, fee=2*C;
        std::map<std::string,std::pair<COutPoint,COutPoint>> funds;

        {
            LOCK(cs_main);
            if (!AreAssetsDeployed() || !GetCurrentAssetCache() ||
                !mempool.size()==0)
                throw std::runtime_error("Asset fixture prerequisites unavailable");
            for (const auto& item :
                    std::vector<std::pair<std::string,std::string>>{
                        {"ECONA","a001"},{"ECONB","a002"},{"ECONC","a003"}}) {
                const std::string& root=item.first;
                const uint256 hash=uint256S(item.second.c_str());
                const COutPoint native(hash,0), owner(hash,1);
                CScript ownerScript=payA;
                CAssetTransfer ownership(root+"!",OWNER_ASSET_AMOUNT);
                ownership.ConstructTransaction(ownerScript);
                pcoinsTip->AddCoin(native,Coin(CTxOut(funding,payA),1,false),false);
                pcoinsTip->AddCoin(owner,Coin(CTxOut(0,ownerScript),1,false),false);
                CNewAsset asset(root,COIN,0,1,0,"");
                const std::string address=EncodeDestination(
                    ownerA.GetPubKey().GetID());
                if (!GetCurrentAssetCache()->AddNewAsset(
                        asset,address,1,first.GetHash()) ||
                    !GetCurrentAssetCache()->AddOwnerAsset(root+"!",address))
                    throw std::runtime_error("Parent asset fixture setup failed");
                funds.emplace(root,std::make_pair(native,owner));
            }
        }

        auto signInputs=[&](CMutableTransaction tx) {
            LOCK(cs_main);
            for (unsigned i=0;i<tx.vin.size();++i) {
                const Coin& coin=pcoinsTip->AccessCoin(tx.vin[i].prevout);
                if (coin.IsSpent())
                    throw std::runtime_error("Fixture funding input unavailable");
                tx.vin[i].scriptSig.clear();
                if (!SignSignature(keys,coin.out.scriptPubKey,tx,i,
                                   coin.out.nValue,SIGHASH_ALL))
                    throw std::runtime_error("Funded input signing failed");
            }
            return tx;
        };
        auto issue=[&](const std::string& root,CAmount burn) {
            CMutableTransaction tx;
            tx.vin.emplace_back(funds.at(root).first);
            tx.vin.emplace_back(funds.at(root).second);
            tx.vout.emplace_back(funding-burn-fee,payA);
            tx.vout.emplace_back(burn,GetScriptForDestination(
                DecodeDestination(GetBurnAddress(AssetType::SUB))));
            CScript transferScript=payA;
            CAssetTransfer transfer(root+"!",OWNER_ASSET_AMOUNT);
            transfer.ConstructTransaction(transferScript);
            tx.vout.emplace_back(0,transferScript);
            CNewAsset asset(root+"/SUB",COIN,0,1,0,"");
            CScript ownerScript=payA,assetScript=payA;
            asset.ConstructOwnerTransaction(ownerScript);
            asset.ConstructTransaction(assetScript);
            tx.vout.emplace_back(0,ownerScript);
            tx.vout.emplace_back(0,assetScript);
            return signInputs(tx);
        };
        auto admit=[&](const CMutableTransaction& tx) {
            LOCK(cs_main);
            CValidationState state;
            bool missing=false;
            const bool accepted=AcceptToMemoryPool(
                mempool,state,MakeTransactionRef(tx),&missing,nullptr,
                false,10*C,false);
            std::cout<<"INFO: mempool accepted="<<accepted
                     <<" missing="<<missing
                     <<" reason="<<state.GetRejectReason()<<std::endl;
            return std::make_pair(accepted,state.GetRejectReason());
        };
        auto pending=[&](const CMutableTransaction& tx) {
            LOCK(cs_main);
            return mempool.exists(CTransaction(tx).GetHash());
        };
        auto contains=[](const CBlock& block,const CMutableTransaction& tx) {
            const uint256 hash=CTransaction(tx).GetHash();
            return std::any_of(block.vtx.begin(),block.vtx.end(),
                [&](const CTransactionRef& item) {
                    return item->GetHash()==hash;
                });
        };

        bool fundingReady=true;
        {
            LOCK(cs_main);
            for (const auto& item:funds)
                fundingReady=fundingReady &&
                    pcoinsTip->HaveCoin(item.second.first) &&
                    pcoinsTip->HaveCoin(item.second.second);
        }
        check(fundingReady,
              "private fixture supplies native funds and parent ownership inputs");

        const auto premature=issue("ECONA",80*C);
        const auto early=admit(premature);
        check(!early.first &&
              early.second=="bad-txns-issue-burn-not-found" &&
              !pending(premature),
              "actual mempool rejects a funded premature 80 VIN burn");

        const auto stale=issue("ECONA",100*C);
        const auto admittedOld=admit(stale);
        check(admittedOld.first && pending(stale),
              "actual mempool accepts signed funded issuance at 100 VIN");

        const CBlock preview=buildEconomic();
        check(contains(preview,stale),
              "assembler includes the currently valid funded asset transaction");

        // Temporarily raise only this fixture's assembler fee threshold:
        // advance the chain while keeping the old transaction pending.
        const std::string oldBlockFee=gArgs.GetArg(
            "-blockmintxfee",std::string("0.01"));
        gArgs.ForceSetArg("-blockmintxfee","1000.0");
        CBlock seventh=buildEconomic();
        CBlock eighth;
        if (contains(seventh,stale) || !submit(seventh))
            throw std::runtime_error("Private block seven preparation failed");
        eighth=buildEconomic();
        if (contains(eighth,stale) || !submit(eighth))
            throw std::runtime_error("Private block eight preparation failed");
        gArgs.ForceSetArg("-blockmintxfee",oldBlockFee);
        check(chainActive.Height()==8 && pending(stale),
              "old-rate transaction remains pending across the burn boundary");

        const auto obsolete=issue("ECONB",100*C);
        const auto rejectedOld=admit(obsolete);
        check(!rejectedOld.first &&
              rejectedOld.second=="bad-txns-issue-burn-not-found" &&
              !pending(obsolete),
              "actual mempool rejects funded issuance using the obsolete burn");

        const auto fresh=issue("ECONB",80*C);
        const auto admittedNew=admit(fresh);
        check(admittedNew.first && pending(fresh),
              "actual mempool accepts signed funded issuance at 80 VIN");

        CMutableTransaction payment;
        payment.vin.emplace_back(funds.at("ECONC").first);
        payment.vout.emplace_back(funding-fee,payB);
        payment=signInputs(payment);
        const auto admittedPayment=admit(payment);
        check(admittedPayment.first && pending(payment),
              "independent ordinary payment passes actual mempool admission");

        const CBlock clean=buildEconomic();
        check(contains(clean,fresh) && contains(clean,payment) &&
              !contains(clean,stale) && pending(stale),
              "template retains valid issuance and payment while excluding stale burn");

        // Replace only the fresh issuance with its same-fee old-burn version.
        // Preserve and recompute the witness commitment before producer signing.
        CBlock bad=QpWithoutProof(clean);
        bool replaced=false;
        for (size_t i=1;i<bad.vtx.size();++i) {
            if (bad.vtx[i]->GetHash()==CTransaction(fresh).GetHash()) {
                bad.vtx[i]=MakeTransactionRef(obsolete);
                replaced=true;
            }
        }
        if (!replaced)
            throw std::runtime_error("Payout probe transaction missing");
        CMutableTransaction coinbase(*bad.vtx[0]);
        for (auto& output:coinbase.vout) {
            const CScript& script=output.scriptPubKey;
            if (script.size()>=38 &&
                script[0]==OP_RETURN && script[1]==0x24 &&
                script[2]==0xaa && script[3]==0x21 &&
                script[4]==0xa9 && script[5]==0xed) {
                const auto& nonce=coinbase.vin[0].scriptWitness.stack;
                if (nonce.size()!=1 || nonce[0].size()!=32)
                    throw std::runtime_error("Witness nonce shape changed");
                std::vector<unsigned char> commitment(36);
                commitment[0]=0xaa; commitment[1]=0x21;
                commitment[2]=0xa9; commitment[3]=0xed;
                const uint256 witnessRoot=BlockWitnessMerkleRoot(bad);
                CHash256().Write(witnessRoot.begin(),32)
                    .Write(nonce[0].data(),32)
                    .Finalize(commitment.data()+4);
                output.scriptPubKey=CScript()<<OP_RETURN<<commitment;
            }
        }
        bad.vtx[0]=MakeTransactionRef(std::move(coinbase));
        bad=resign(bad);
        CValidationState badState;
        bool validProbe=false;
        {
            LOCK(cs_main);
            validProbe=TestBlockValidity(
                badState,params,bad,chainActive.Tip(),false,true);
        }
        std::cout<<"INFO: block probe reason="
                 <<badState.GetRejectReason()<<std::endl;
        const bool rejected=!submit(bad);
        check(!validProbe && rejected && chainActive.Height()==8 &&
              badState.GetRejectReason()=="bad-txns-issue-burn-not-found",
              "real receiver rejects signed old-burn block for its burn rule");

        const bool connected=submit(clean);
        bool confirmed=false;
        {
            LOCK(cs_main);
            confirmed=connected && chainActive.Height()==9 &&
                pcoinsTip->GetBestBlock()==clean.GetHash() &&
                !pcoinsTip->HaveCoin(funds.at("ECONB").first) &&
                !pcoinsTip->HaveCoin(funds.at("ECONB").second) &&
                !pcoinsTip->HaveCoin(funds.at("ECONC").first);
        }
        check(confirmed && !pending(fresh) && !pending(payment),
              "clean block connects and consumes the valid funded inputs");

        bool retained=false;
        {
            LOCK(cs_main);
            CNewAsset acceptedAsset;
            retained=pcoinsTip->HaveCoin(funds.at("ECONA").first) &&
                pcoinsTip->HaveCoin(funds.at("ECONA").second) &&
                GetCurrentAssetCache()->GetAssetMetaDataIfExists(
                    "ECONB/SUB",acceptedAsset);
        }
        check(retained && pending(stale),
              "accepted asset state advances while stale transaction and inputs remain");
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
