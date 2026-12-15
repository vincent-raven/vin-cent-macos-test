#include "base58.h"
#include "script/standard.h"
#include "assets/assets.h"
#include "consensus/tx_verify.h"
#include "vineconomicburn.h"
#include "vineconomicchain.h"
#include "vineconomicprofile.h"
#include "vinrewardchain.h"
#if defined(HAVE_CONFIG_H)
#include "config/raven-config.h"
#endif
#include "vinparticipationwire.h"
#include "consensus/consensus.h"
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#include "wallet/coincontrol.h"
#include "txmempool.h"
#endif
#include <memory>
#include "hash.h"
#include "vinparticipationreplaycache.h"
#include "vinblocksmithbranchvalidator.h"
#include "vinparticipationbranch.h"
#include "vinparticipationblock.h"
#include "vinqpregtest.h"
#include "vinnetworkpolicy.h"
#include "vinblocksmithreplayvalidator.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "chainparams.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "key.h"
#include "lottery.h"
#include "miner.h"
#include "pow.h"
#include "script/standard.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"
#include <algorithm>
#include <limits>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace vinqpregtest {
namespace {
struct Policy {
    bool enabled = false;
    bool incremental = false;
    bool networkEconomics = false;
    int64_t payoutActivation = 0;
    int64_t activation = 0, cutoff = 0, replay = 0;
    int64_t freezeDepth = 0;
    int64_t window = 0, anchorAge = 0, winners = 0;
    CPubKey issuer;
};


// Adapt the existing policy to the common parameter definition.
// Local replay configuration remains outside the shared policy.
vinnetwork::QualificationPolicy SharedQualificationPolicy(const Policy& p)
{
    vinnetwork::QualificationPolicy shared;
    shared.enabled = p.enabled;
    shared.activationHeight = p.activation;
    shared.fixedCutoffHeight = p.cutoff;
    shared.freezeDepth = p.freezeDepth;
    shared.evidenceWindow = p.window;
    shared.maximumAnchorAge = p.anchorAge;
    shared.winnerCount = p.winners;
    shared.issuerPublicKey.assign(p.issuer.begin(), p.issuer.end());
    return shared;
}

bool Number(const char* name, int64_t minimum, int64_t maximum, int64_t& value)
{
    const std::string text = gArgs.GetArg(name, std::string());
    if (text.empty() || !std::all_of(text.begin(), text.end(),
        [](unsigned char c) { return c >= '0' && c <= '9'; })) return false;
    try {
        size_t used = 0;
        value = std::stoll(text, &used);
        return used == text.size() && value >= minimum && value <= maximum;
    } catch (...) {
        return false;
    }
}

bool ReadPolicy(const CChainParams& params, Policy& p)
{
    const auto& shared = params.VinQualificationPolicy();
    if (!vinnetwork::ValidQualificationParameters(shared)) return false;
    const auto& economic = params.VinEconomicPolicy();
    if (!vinnetwork::ValidEconomicParameters(economic, shared)) return false;
    if (economic.enabled &&
        !CPubKey(economic.authorityPublicKey).IsFullyValid()) return false;
    if (shared.enabled) {
        // Consensus values come from the selected chain, not local overrides.
        // Replay batch size remains a bounded local operating option.
        Policy configured;
        configured.enabled = true;
        configured.incremental = true;
        configured.networkEconomics = economic.enabled;
        configured.payoutActivation =
            economic.enabled ? economic.payoutActivationHeight : 0;
        configured.activation = shared.activationHeight;
        configured.cutoff = shared.fixedCutoffHeight;
        configured.freezeDepth = shared.freezeDepth;
        configured.window = shared.evidenceWindow;
        configured.anchorAge = shared.maximumAnchorAge;
        configured.winners = shared.winnerCount;
        configured.replay = 4096;
        if (!gArgs.GetArg("-vinqpmaxreplay", std::string()).empty() &&
            !Number("-vinqpmaxreplay", 1, 4096, configured.replay))
            return false;
        configured.issuer = CPubKey(shared.issuerPublicKey);
        if (!configured.issuer.IsFullyValid()) return false;
        p = configured;
        return true;
    }

    p.enabled = gArgs.GetBoolArg("-vinqpenforce", false);
    if (!p.enabled)
        return !gArgs.GetBoolArg("-vineconenforce", false) &&
            gArgs.GetArg("-vineconamountheight",std::string()).empty();
    if (params.NetworkIDString() != CBaseChainParams::REGTEST) return false;
    p.incremental = gArgs.GetBoolArg("-vinqpcheckpointreplay", false);
    if (!Number("-vinqpactivationheight", 2,
                std::numeric_limits<int>::max() - 1, p.activation) ||
        !Number("-vinqpmaxreplay", 1, 4096, p.replay) ||
        !Number("-vinqpevidencewindow", 1, 4096, p.window) ||
        !Number("-vinqpmaxanchorage", 1, 4096, p.anchorAge) ||
        !Number("-vinqpwinnercount", 1, 1024, p.winners)) return false;
    // VIN_QP_ROLLING_CUTOFF_V1
    // A nonempty freeze depth selects rolling mode. Fixed mode is retained.
    const std::string depth = gArgs.GetArg(
        "-vinqpfreezedepth", std::string());
    if (depth.empty()) {
        if (!Number("-vinqpfreezeheight", 0, p.activation - 2, p.cutoff))
            return false;
    } else {
        if (!gArgs.GetArg("-vinqpfreezeheight", std::string()).empty() ||
            !Number("-vinqpfreezedepth", 1, p.activation - 1, p.freezeDepth))
            return false;
    }
    const std::string text = gArgs.GetArg(
        "-vinqpissuerpubkey", std::string());
    if ((text.size() != 66 && text.size() != 130) || !IsHex(text))
        return false;
    p.issuer = CPubKey(ParseHex(text));
    return p.issuer.IsFullyValid() &&
        vinnetwork::ValidQualificationParameters(
            SharedQualificationPolicy(p));
}

bool SelectionCutoff(const CBlockIndex* parent,
                     const Policy& p, int64_t& height)
{
    if (!parent) return false;
    return vinnetwork::QualificationCutoff(
        SharedQualificationPolicy(p), parent->nHeight, height);
}

// VIN_QP_CHECKPOINT_REPLAY_V1
bool ReplayThrough(
    const CBlockIndex* parent,
    const vinparticipation::ReplayState& initial,
    const vinparticipation::BlockReader& reader,
    const Policy& p,
    vinparticipation::ReplayState& output)
{
    // Actual callers already serialize chain access; recursive locking also
    // protects direct API calls and the shared in-memory snapshot owner.
    LOCK(cs_main);
    static uint256 context;
    static std::unique_ptr<vinparticipation::ParentReplayCache> cache;
    if (!p.incremental) {
        cache.reset();
        context.SetNull();
        return vinparticipation::ReconstructParentBranch(
            parent, initial, reader, size_t(p.replay), output);
    }
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/QP-REPLAY-CACHE-V1");
    writer << initial.TipHash() << p.issuer << p.window << p.anchorAge;
    const uint256 expected = writer.GetHash();
    if (!cache || context != expected) {
        cache.reset(new vinparticipation::ParentReplayCache(
            initial.TipHash(), p.issuer, p.window, p.anchorAge));
        context = expected;
    }
    return cache->Reconstruct(parent, reader, size_t(p.replay), output);
}

bool BindHeight(CBlock& block, const CBlockIndex* parent)
{
    if (!parent || parent->nHeight < 0 ||
        parent->nHeight == std::numeric_limits<int>::max() ||
        block.hashPrevBlock != parent->GetBlockHash()) return false;
    const uint32_t height = uint32_t(parent->nHeight + 1);
    if (block.GetBlockTime() < nKAWPOWActivationTime) {
        if (block.nHeight != 0 && block.nHeight != height) return false;
        block.nHeight = height;
    } else if (block.nHeight != height) {
        return false;
    }
    return true;
}

bool ReadSigningKey(CKey& key)
{
    const std::string path = gArgs.GetArg(
        "-vinqpnodekeyfile", std::string());
    if (path.empty() || path[0] != '/') return false;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != getuid() || (info.st_mode & 077) ||
        info.st_size < 64 || info.st_size > 66) {
        close(fd);
        return false;
    }
    char data[67] = {};
    size_t used = 0;
    while (used < size_t(info.st_size)) {
        const ssize_t amount = read(fd, data + used, size_t(info.st_size) - used);
        if (amount <= 0) {
            close(fd);
            return false;
        }
        used += size_t(amount);
    }
    close(fd);
    std::string text(data, used);
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
        text.pop_back();
    if (text.size() != 64 || !IsHex(text)) return false;
    const auto bytes = ParseHex(text);
    key.Set(bytes.begin(), bytes.end(), true);
    return key.IsValid();
}


bool RewardThrough(const CBlockIndex* parent, const CChainParams& params,
                   const Policy& p, vinrewardchain::Snapshot& output)
{
    LOCK(cs_main);
    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/REWARD-BRANCH-CACHE-V1");
    writer << genesis << p.issuer;
    const uint256 expected = writer.GetHash();
    static uint256 context;
    static std::unique_ptr<vinrewardchain::Cache> cache;
    if (!cache || context != expected) {
        cache.reset(new vinrewardchain::Cache(genesis, p.issuer));
        context = expected;
    }
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& block) {
            return ReadBlockFromDisk(block, &index, params.GetConsensus());
        };
    return cache->Reconstruct(parent, reader, size_t(p.replay), output);
}


bool EconomicEnforced(const CChainParams& params)
{
    return params.VinEconomicPolicy().enabled ||
        gArgs.GetBoolArg("-vineconenforce",false);
}

bool EconomicConfiguration(
    const CChainParams& params,vineconomics::Bounds& bounds,
    std::vector<vineconomics::Stage>& initial,
    int64_t& minimumDelay,int64_t& maximumDelay)
{
    const auto& shared=params.VinEconomicPolicy();
    if (shared.enabled) {
        if (!vinnetwork::ValidEconomicParameters(
                shared,params.VinQualificationPolicy()) ||
            !CPubKey(shared.authorityPublicKey).IsFullyValid())
            return false;
        bounds=shared.bounds;
        initial=shared.initialStages;
        minimumDelay=shared.minimumUpdateDelay;
        maximumDelay=shared.maximumUpdateDelay;
        return true;
    }
    if (params.NetworkIDString()!=CBaseChainParams::REGTEST)
        return false;
    bounds=vineconomics::RegtestBounds();
    initial=vineconomics::RegtestStages(params);
    minimumDelay=2;
    maximumDelay=20;
    return true;
}

bool EconomicAuthority(const CChainParams& params,CPubKey& authority)
{
    const auto& shared=params.VinEconomicPolicy();
    if (shared.enabled) {
        if (!vinnetwork::ValidEconomicParameters(
                shared,params.VinQualificationPolicy()))
            return false;
        CPubKey candidate(shared.authorityPublicKey);
        if (!candidate.IsFullyValid()) return false;
        authority=candidate;
        return true;
    }
    if (params.NetworkIDString()!=CBaseChainParams::REGTEST)
        return false;
    const std::string text=gArgs.GetArg(
        "-vineconauthority",std::string());
    if ((text.size()!=66 && text.size()!=130) || !IsHex(text))
        return false;
    authority=CPubKey(ParseHex(text));
    return authority.IsFullyValid();
}

bool EconomicThrough(
    const CBlockIndex* parent,const CChainParams& params,
    const Policy& p,vineconomicchain::Snapshot& output)
{
    LOCK(cs_main);
    CPubKey authority;
    if (!p.enabled || !EconomicAuthority(params,authority))
        return false;
    const uint256 genesis=params.GetConsensus().hashGenesisBlock;
    vineconomics::Bounds bounds;
    std::vector<vineconomics::Stage> initial;
    int64_t minimumDelay=0,maximumDelay=0;
    if (!EconomicConfiguration(
            params,bounds,initial,minimumDelay,maximumDelay))
        return false;

    vineconomics::Update profile;
    profile.genesis=genesis;
    profile.sequence=1;
    profile.effectiveHeight=1;
    profile.stages=initial;
    CHashWriter writer(SER_GETHASH,0);
    writer<<std::string("VIN-CENT/ECONOMIC-BRANCH-CACHE-V1")
          <<genesis<<authority<<vineconomics::UpdateDigest(profile)
          <<bounds.maximumSubsidy<<bounds.maximumRecipients
          <<uint64_t(bounds.maximumStages)<<minimumDelay<<maximumDelay;
    for (size_t i=0;i<vineconomics::BURN_COUNT;++i)
        writer<<bounds.minimumBurns[i]<<bounds.maximumBurns[i];

    const uint256 expected=writer.GetHash();
    static uint256 context;
    static std::unique_ptr<vineconomicchain::Cache> cache;
    if (!cache || context!=expected) {
        cache.reset(new vineconomicchain::Cache(
            genesis,authority,bounds,initial,minimumDelay,maximumDelay));
        context=expected;
    }
    const vinparticipation::BlockReader reader=
        [&params](const CBlockIndex& index,CBlock& block) {
            return ReadBlockFromDisk(block,&index,params.GetConsensus());
        };
    return cache->Reconstruct(parent,reader,size_t(p.replay),output);
}

bool CheckEconomicRecords(
    const CBlock& block,const CBlockIndex* parent,
    const CChainParams& params,const Policy& p)
{
    if (!EconomicEnforced(params))
        return true;
    CPubKey authority;
    if (!EconomicAuthority(params,authority))
        return false;
    vineconomics::Bounds bounds;
    std::vector<vineconomics::Stage> initial;
    int64_t minimumDelay=0,maximumDelay=0;
    if (!EconomicConfiguration(
            params,bounds,initial,minimumDelay,maximumDelay))
        return false;
    vineconomicchain::Snapshot current(
        params.GetConsensus().hashGenesisBlock,authority,
        bounds,initial,minimumDelay,maximumDelay);
    return parent && EconomicThrough(parent,params,p,current) &&
        vineconomicchain::Append(
            current,int64_t(parent->nHeight)+1,block,block.GetHash());
}

bool CheckRewardRecords(const CBlock& block, const CBlockIndex* parent,
                        const CChainParams& params, const Policy& p)
{
    vinrewardchain::Snapshot current(
        params.GetConsensus().hashGenesisBlock, p.issuer);
    return parent && RewardThrough(parent, params, p, current) &&
        vinrewardchain::Append(current, int64_t(parent->nHeight) + 1,
                               block, block.GetHash());
}


bool PayoutActive(const CBlockIndex* parent, const Policy& p, bool& active)
{
    active = false;
    if (p.networkEconomics) {
        if (!p.enabled || !parent || parent->nHeight<0 ||
            parent->nHeight==std::numeric_limits<int>::max())
            return false;
        active=int64_t(parent->nHeight)+1>=p.payoutActivation;
        return true;
    }
    if (gArgs.GetArg("-vinqppayoutheight", std::string()).empty())
        return true;
    int64_t height = 0;
    if (!p.enabled || !parent || parent->nHeight < 0 ||
        !Number("-vinqppayoutheight", p.activation,
                std::numeric_limits<int>::max() - 1, height))
        return false;
    active = int64_t(parent->nHeight) + 1 >= height;
    return true;
}


bool EconomicAmountActive(
    const CBlockIndex* parent,const CChainParams& params,
    const Policy& p,bool& active)
{
    active=false;
    const auto& shared=params.VinEconomicPolicy();
    if (shared.enabled) {
        if (!p.enabled || !parent || parent->nHeight<0 ||
            parent->nHeight==std::numeric_limits<int>::max() ||
            !vinnetwork::ValidEconomicParameters(
                shared,params.VinQualificationPolicy()))
            return false;
        active=int64_t(parent->nHeight)+1>=shared.amountActivationHeight;
        return true;
    }
    if (gArgs.GetArg("-vineconamountheight",std::string()).empty())
        return true;
    int64_t height=0,payoutHeight=0;
    if (!p.enabled || !parent ||
        params.NetworkIDString()!=CBaseChainParams::REGTEST ||
        !gArgs.GetBoolArg("-vineconenforce",false) ||
        !Number("-vineconamountheight",p.activation,
                std::numeric_limits<int>::max()-1,height) ||
        !Number("-vinqppayoutheight",p.activation,
                std::numeric_limits<int>::max()-1,payoutHeight) ||
        height<payoutHeight)
        return false;
    active=int64_t(parent->nHeight)+1>=height;
    return true;
}

bool FrozenEconomicValues(
    const CBlockIndex* parent,
    const vinparticipation::ReplayState& frozen,
    const CChainParams& params,vineconomics::Values& output)
{
    std::vector<vinparticipation::Entry> entries;
    if (!frozen.Eligible(entries)) return false;
    std::vector<uint64_t> accounts;
    for (const auto& entry:entries)
        accounts.push_back(entry.accountId);
    std::sort(accounts.begin(),accounts.end());
    accounts.erase(std::unique(accounts.begin(),accounts.end()),accounts.end());
    if (accounts.empty()) return false;
    bool locked=false;
    return EconomicValues(parent,uint64_t(accounts.size()),
                          params,output,locked);
}

bool SelectConfiguredAccounts(
    const CBlockIndex* parent, const vinparticipation::ReplayState& frozen,
    const CChainParams& params, const Policy& p, const uint256& seed,
    std::vector<uint64_t>& selected, int* allCount = nullptr)
{
    bool active = false;
    if (!PayoutActive(parent, p, active)) return false;
    if (!active)
        return frozen.SelectBlocksmithAccounts(seed, int(p.winners), selected);

    std::vector<vinparticipation::Entry> entries;
    if (!frozen.Eligible(entries)) return false;
    std::vector<uint64_t> all;
    for (const auto& entry : entries) all.push_back(entry.accountId);
    std::sort(all.begin(), all.end());
    all.erase(std::unique(all.begin(), all.end()), all.end());
    if (all.size() > size_t(std::numeric_limits<int>::max())) return false;
    if (allCount) *allCount = int(all.size());

    int64_t cutoffHeight = 0;
    if (!SelectionCutoff(parent, p, cutoffHeight) ||
        frozen.Height() != cutoffHeight)
        return false;
    const CBlockIndex* cutoff = parent->GetAncestor(int(cutoffHeight));
    vinrewardchain::Snapshot rewards(
        params.GetConsensus().hashGenesisBlock, p.issuer);
    if (!cutoff || !RewardThrough(cutoff, params, p, rewards))
        return false;
    std::vector<uint64_t> candidates;
    for (uint64_t account : all) {
        CScript address;
        if (rewards.addresses.At(
                account, int64_t(parent->nHeight) + 1, address))
            candidates.push_back(account);
    }
    selected.clear();
    if (candidates.empty()) return true;
    int winnerCount=int(p.winners);
    bool economicActive=false;
    if (!EconomicAmountActive(parent,params,p,economicActive))
        return false;
    if (economicActive) {
        vineconomics::Values values;
        if (!FrozenEconomicValues(parent,frozen,params,values))
            return false;
        winnerCount=int(values.recipients);
    }
    selected = vinselection::SelectAccounts(candidates, seed, winnerCount);
    return !selected.empty();
}

bool ExpectedPayouts(
    const CBlockIndex* parent, const CChainParams& params, const Policy& p,
    CAmount subsidy, CAmount fees, std::vector<CTxOut>& outputs)
{
    if (!parent || !MoneyRange(subsidy) || fees < 0 ||
        !MoneyRange(fees) || subsidy > MAX_MONEY - fees)
        return false;
    int64_t cutoffHeight = 0;
    if (!SelectionCutoff(parent, p, cutoffHeight)) return false;
    const CBlockIndex* cutoff = parent->GetAncestor(int(cutoffHeight));
    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(
        genesis, p.issuer, p.window, p.anchorAge), frozen = initial;
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& block) {
            return ReadBlockFromDisk(block, &index, params.GetConsensus());
        };
    if (!cutoff || !ReplayThrough(cutoff, initial, reader, p, frozen))
        return false;
    const uint256 seed = lottery::Seed(parent->GetBlockHash(),
        lottery::SlotFromHeight(parent->nHeight + 1,
                                params.GenesisBlock().nTime));
    std::vector<uint64_t> selected;
    if (!SelectConfiguredAccounts(parent, frozen, params, p, seed, selected) ||
        selected.empty())
        return false;
    vinrewardchain::Snapshot rewards(genesis, p.issuer);
    if (!RewardThrough(cutoff, params, p, rewards)) return false;
    bool economicHandled=false;
    if (!ConfiguredSubsidy(parent,params,subsidy,economicHandled) ||
        !MoneyRange(subsidy) || subsidy>MAX_MONEY-fees)
        return false;
    const auto parts = lottery::SplitReward(subsidy, int(selected.size()));
    if (parts.size() != selected.size()) return false;
    std::vector<CTxOut> result;
    for (size_t i = 0; i < selected.size(); ++i) {
        CScript address;
        if (!rewards.addresses.At(
                selected[i], int64_t(parent->nHeight) + 1, address))
            return false;
        CAmount value = parts[i] + (i == 0 ? fees : 0);
        if (!MoneyRange(value)) return false;
        result.emplace_back(value, address);
    }
    outputs.swap(result);
    return true;
}

bool SignFinal(CBlock& block, const CBlockIndex* parent,
               const CChainParams& params)
{
    Policy p;
    if (!ReadPolicy(params, p)) return false;
    if (!p.enabled) return true;
    if (!parent) return false;
    if (int64_t(parent->nHeight) + 1 < p.activation) return true;

    int64_t account = 0;
    CKey key;
    if (!Number("-vinqpaccount", 1, std::numeric_limits<int64_t>::max(), account) ||
        !ReadSigningKey(key)) return false;
    CBlock candidate = block;
    if (!BindHeight(candidate, parent)) return false;
    candidate.nBits = GetNextWorkRequired(parent, &candidate, params.GetConsensus());
    candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
    vinproducer::Proof proof;
    proof.genesis = params.GetConsensus().hashGenesisBlock;
    proof.height = parent->nHeight + 1;
    proof.parent = parent->GetBlockHash();
    proof.account = uint64_t(account);
    proof.node = lottery::IdFromScript(
        GetScriptForDestination(key.GetPubKey().GetID()));
    if (!vinproducer::UnsignedCandidate(candidate, proof.candidate) ||
        !vinproducer::Sign(proof, key) ||
        !vinproducer::AttachProof(candidate, proof)) return false;
    candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
    candidate.fChecked = false;
    block = std::move(candidate);
    return true;
}
}



// VIN_QP_AUTOPARTICIPATE_REGTEST_V1
bool PublishParticipation(CWallet* wallet, CConnman* connman,
                          const CChainParams& params)
{
#ifdef ENABLE_WALLET
    if (!gArgs.GetBoolArg("-vinqpautoparticipate", false) ||
        (!params.VinQualificationPolicy().enabled &&
         params.NetworkIDString() != CBaseChainParams::REGTEST) || !wallet)
        return false;
    LOCK2(cs_main, wallet->cs_wallet);
    Policy p;
    int64_t rate = 0, cap = 0, account = 0;
    if (!ReadPolicy(params, p) || !p.enabled ||
        !Number("-vinqppublishfeerate", 1, COIN, rate) ||
        !Number("-vinqppublishmaxfee", 1, COIN, cap) ||
        !Number("-vinqpaccount", 1,
                std::numeric_limits<int64_t>::max(), account) ||
        wallet->IsLocked())
        return false;
    static bool broadcastWarning = false;
    if (!wallet->GetBroadcastTransactions()) {
        if (!broadcastWarning)
            LogPrintf("VIN QP: publication wallet broadcasting disabled\n");
        broadcastWarning = true;
        return false;
    }
    broadcastWarning = false;
    const CBlockIndex* parent = chainActive.Tip();
    if (!parent || parent->nHeight < 1 ||
        parent->nHeight == std::numeric_limits<int>::max())
        return false;
    CKey key;
    if (!ReadSigningKey(key)) return false;
    const uint160 node = lottery::IdFromScript(
        GetScriptForDestination(key.GetPubKey().GetID()));
    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(
        genesis, p.issuer, p.window, p.anchorAge), current = initial;
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& block) {
            return ReadBlockFromDisk(block, &index, params.GetConsensus());
        };
    if (!ReplayThrough(parent, initial, reader, p, current)) return false;
    vinpulse::Pulse authorization;
    int64_t latest = 0;
    if (!current.PublicationContext(
            uint64_t(account), node, authorization, latest))
        return false;
    const int64_t interval = p.window == 1 ? 0 : p.window / 2;
    if (latest > 0 && int64_t(parent->nHeight) - latest < interval)
        return false;
    const uint256 authorizationDigest = vinpulse::Digest(authorization);

    auto pending = [&](const CTransaction& tx) {
        for (const auto& output : tx.vout) {
            vinparticipation::Evidence e;
            if (!vinparticipation::ParseEvidenceScript(output.scriptPubKey, e) ||
                e.genesis != genesis || e.accountId != uint64_t(account) ||
                e.nodeId != node ||
                e.authorizationSequence != authorization.sequence ||
                e.authorizationDigest != authorizationDigest ||
                !vinparticipation::VerifySignature(e, genesis) ||
                e.anchorHeight < 1 || e.anchorHeight > parent->nHeight ||
                int64_t(parent->nHeight) + 1 - e.anchorHeight > p.anchorAge)
                continue;
            const CBlockIndex* anchor =
                parent->GetAncestor(static_cast<int>(e.anchorHeight));
            if (anchor && anchor->GetBlockHash() == e.anchorHash)
                return true;
        }
        return false;
    };
    for (const auto& item : mempool.infoAll())
        if (item.tx && pending(*item.tx)) return false;
    // Wallet history also covers startup before mempool restoration finishes.
    for (const auto& item : wallet->mapWallet) {
        const CWalletTx& tx = item.second;
        if (tx.tx && !tx.isAbandoned() &&
            tx.GetDepthInMainChain() == 0 && pending(*tx.tx))
            return false;
    }

    // Use one confirmed, spendable output large enough for the full fee cap.
    // Never build a publication on unconfirmed or stale-record change.
    CCoinControl control;
    bool funding = false;
    for (const auto& item : wallet->mapWallet) {
        const CWalletTx& tx = item.second;
        const int depth = tx.GetDepthInMainChain();
        if (!tx.tx || depth < 1 ||
            (tx.IsCoinBase() && depth <= COINBASE_MATURITY))
            continue;
        for (unsigned i = 0; i < tx.tx->vout.size(); ++i) {
            const CTxOut& output = tx.tx->vout[i];
            if (output.nValue >= cap &&
                (wallet->IsMine(output) & ISMINE_SPENDABLE) &&
                !wallet->IsSpent(item.first, i)) {
                control.Select(COutPoint(item.first, i));
                funding = true;
                break;
            }
        }
        if (funding) break;
    }
    if (!funding) return false;

    // At most one funding attempt per accepted tip and publication policy.
    CHashWriter attemptWriter(SER_GETHASH, 0);
    attemptWriter << std::string("VIN-CENT/QP-PUBLICATION-ATTEMPT-V1");
    attemptWriter << genesis << parent->GetBlockHash() << p.issuer;
    attemptWriter << uint64_t(account) << node << authorizationDigest;
    attemptWriter << p.window << p.anchorAge << rate << cap;
    const uint256 context = attemptWriter.GetHash();
    static uint256 attempted;
    if (attempted == context) return false;
    attempted = context;

    vinparticipation::Evidence evidence;
    evidence.genesis = genesis;
    evidence.accountId = uint64_t(account);
    evidence.nodeId = node;
    evidence.authorizationSequence = authorization.sequence;
    evidence.authorizationDigest = authorizationDigest;
    evidence.anchorHeight = parent->nHeight;
    evidence.anchorHash = parent->GetBlockHash();
    CScript script;
    if (!vinparticipation::Sign(evidence, key) ||
        !vinparticipation::MakeEvidenceScript(evidence, script))
        return false;

    control.m_feerate = CFeeRate(rate);
    control.signalRbf = false;
    CReserveKey reserve(wallet);
    CWalletTx transaction;
    transaction.BindWallet(wallet);
    CAmount fee = 0;
    int change = -1;
    std::string reason;
    const std::vector<CRecipient> recipients{{script, 0, false}};
    if (!wallet->CreateTransaction(
            recipients, transaction, reserve, fee, change, reason, control))
        return false;
    if (fee <= 0 || fee > cap) {
        LogPrintf("VIN QP: publication fee exceeds configured cap\n");
        return false;
    }
    CValidationState preflight;
    bool missing = false;
    if (!AcceptToMemoryPool(mempool, preflight, transaction.tx,
                            &missing, nullptr, false, cap, true))
        return false;
    CValidationState committed;
    if (!wallet->CommitTransaction(transaction, reserve, connman, committed) ||
        !mempool.exists(transaction.GetHash()))
        return false;
    LogPrintf("VIN QP: participation published %s fee=%d\n",
              transaction.GetHash().GetHex(), fee);
    return true;
#else
    return false;
#endif
}



bool RewardDestination(const CBlockIndex* parent, uint64_t account,
                       const CChainParams& params, CScript& output)
{
    AssertLockHeld(cs_main);
    Policy p;
    if (!ReadPolicy(params, p) || !p.enabled || !parent ||
        parent->nHeight < 0 ||
        parent->nHeight == std::numeric_limits<int>::max())
        return false;
    vinrewardchain::Snapshot current(
        params.GetConsensus().hashGenesisBlock, p.issuer);
    return RewardThrough(parent, params, p, current) &&
        current.addresses.At(account, int64_t(parent->nHeight) + 1, output);
}


bool ApplyPayouts(
    CBlock& block, const CBlockIndex* parent, const CChainParams& params,
    CAmount subsidy, CAmount fees, bool& handled)
{
    AssertLockHeld(cs_main);
    handled = false;
    Policy p;
    if (!ReadPolicy(params, p) || !PayoutActive(parent, p, handled))
        return false;
    if (!handled) return true;
    if (block.vtx.empty() || !block.vtx[0] ||
        !block.vtx[0]->IsCoinBase())
        return false;
    std::vector<CTxOut> outputs;
    if (!ExpectedPayouts(parent, params, p, subsidy, fees, outputs))
        return false;
    CMutableTransaction coinbase(*block.vtx[0]);
    coinbase.vout = std::move(outputs);
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    block.fChecked = false;
    return true;
}

bool CheckPayouts(
    const CBlock& block, const CBlockIndex* parent,
    const CChainParams& params, CValidationState& state, bool& handled)
{
    AssertLockHeld(cs_main);
    handled = false;
    Policy p;
    if (!ReadPolicy(params, p) || !PayoutActive(parent, p, handled))
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-policy");
    if (!handled) return true;
    if (block.vtx.empty() || !block.vtx[0] ||
        !block.vtx[0]->IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-payout");
    std::vector<CTxOut> paid;
    CAmount total = 0;
    for (const auto& output : block.vtx[0]->vout) {
        if (output.scriptPubKey.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-payout");
        if (output.scriptPubKey[0] == OP_RETURN) continue;
        if (!MoneyRange(output.nValue) ||
            total > MAX_MONEY - output.nValue)
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-payout");
        total += output.nValue;
        paid.push_back(output);
    }
    CAmount subsidy = GetBlockSubsidy(
        parent->nHeight + 1, params.GetConsensus());
    bool economicHandled=false;
    if (!ConfiguredSubsidy(parent,params,subsidy,economicHandled))
        return state.DoS(100,false,REJECT_INVALID,"bad-vin-economics");
    std::vector<CTxOut> expected;
    if (total < subsidy ||
        !ExpectedPayouts(parent, params, p, subsidy, total - subsidy, expected) ||
        paid.size() != expected.size())
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-payout");
    for (size_t i = 0; i < paid.size(); ++i)
        if (paid[i].nValue != expected[i].nValue ||
            paid[i].scriptPubKey != expected[i].scriptPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-payout");
    return true;
}

// VIN_QP_TEMPLATE_RECORDS_V1





namespace {
bool ScheduledAssetBurns(const CChainParams& params)
{
    return params.VinEconomicPolicy().enabled ||
        (params.NetworkIDString()==CBaseChainParams::REGTEST &&
         !gArgs.GetArg("-vineconburnheight",std::string()).empty());
}

bool NeedsAssetBurn(const CTransaction& tx)
{
    for (const auto& output : tx.vout) {
        int type=0;
        bool owner=false;
        if (output.scriptPubKey.IsAssetScript(type,owner) &&
            (type==TX_NEW_ASSET || type==TX_REISSUE_ASSET))
            return true;
        if (output.scriptPubKey.IsNullAssetTxDataScript()) {
            CNullAssetTxData data;
            std::string address;
            if (AssetNullDataFromScript(output.scriptPubKey,data,address) &&
                IsAssetNameAQualifier(data.asset_name) &&
                data.flag==int(QualifierType::ADD_QUALIFIER))
                return true;
        }
    }
    return false;
}
}

bool CheckAssetStructure(
    const CTransaction& tx,CValidationState& state,
    const CChainParams& params,bool duplicates,bool mempool,bool block)
{
    if (!ScheduledAssetBurns(params) || !NeedsAssetBurn(tx))
        return ::CheckTransaction(tx,state,duplicates,mempool,block);

    vinassetburn::Policy structural;
    structural.deferAmounts=true;
    structural.addresses={{
        params.IssueAssetBurnAddress(),
        params.ReissueAssetBurnAddress(),
        params.IssueSubAssetBurnAddress(),
        params.IssueUniqueAssetBurnAddress(),
        params.IssueMsgChannelAssetBurnAddress(),
        params.IssueQualifierAssetBurnAddress(),
        params.IssueSubQualifierAssetBurnAddress(),
        params.IssueRestrictedAssetBurnAddress(),
        params.AddNullQualifierTagBurnAddress()
    }};
    return vinassetburn::CheckTransaction(
        tx,state,duplicates,mempool,block,&structural);
}

bool CheckAssetAdmission(
    const CTransaction& tx,const CBlockIndex* parent,
    const CChainParams& params,CValidationState& state,
    bool duplicates,bool mempool,bool block)
{
    LOCK(cs_main);
    // Payments and participation records do not need an asset-burn lookup.
    if (!ScheduledAssetBurns(params) || !NeedsAssetBurn(tx))
        return ::CheckTransaction(tx,state,duplicates,mempool,block);

    vinassetburn::Policy burns;
    bool handled=false;
    if (!ConfiguredBurnPolicy(parent,params,burns,handled))
        return state.DoS(100,false,REJECT_INVALID,"bad-vin-burn-policy");
    return vinassetburn::CheckTransaction(
        tx,state,duplicates,mempool,block,&burns);
}


bool UsesScheduledAssetBurns(const CChainParams& params)
{
    return ScheduledAssetBurns(params);
}

bool WalletBurnOutput(const AssetType& type,int count,CTxOut& output)
{
    LOCK(cs_main);
    vinassetburn::Policy policy;
    bool handled=false;
    CAmount amount=0;
    if (!ConfiguredBurnPolicy(chainActive.Tip(),GetParams(),policy,handled) ||
        !vinassetburn::Amount(policy,type,count,amount))
        return false;
    const CTxDestination destination=DecodeDestination(GetBurnAddress(type));
    if (!IsValidDestination(destination))
        return false;
    CTxOut candidate(amount,GetScriptForDestination(destination));
    if (!vinassetburn::CheckOutput(candidate,type,count,policy))
        return false;
    output=candidate;
    return true;
}

bool CheckAssetTransaction(
    const CTransaction& tx,const CBlockIndex* parent,
    const CChainParams& params,CValidationState& state)
{
    return CheckAssetAdmission(tx,parent,params,state,true,false,true);
}


bool ConfiguredBurnPolicy(
    const CBlockIndex* parent,const CChainParams& params,
    vinassetburn::Policy& output,bool& handled)
{
    LOCK(cs_main);
    handled=false;
    vinassetburn::Policy result;
    result.parent=parent ? parent->GetBlockHash() : uint256();
    result.height=parent ? int64_t(parent->nHeight)+1 : 0;
    result.amounts=vineconomics::RegtestStages(params).front().values.burns;
    result.addresses={{
        params.IssueAssetBurnAddress(),
        params.ReissueAssetBurnAddress(),
        params.IssueSubAssetBurnAddress(),
        params.IssueUniqueAssetBurnAddress(),
        params.IssueMsgChannelAssetBurnAddress(),
        params.IssueQualifierAssetBurnAddress(),
        params.IssueSubQualifierAssetBurnAddress(),
        params.IssueRestrictedAssetBurnAddress(),
        params.AddNullQualifierTagBurnAddress()
    }};

    const auto& shared=params.VinEconomicPolicy();
    if (!shared.enabled &&
        gArgs.GetArg("-vineconburnheight",std::string()).empty()) {
        output=result;
        return true;
    }

    Policy p;
    int64_t activation=0,amountHeight=0;
    if (!ReadPolicy(params,p) || !p.enabled || !parent ||
        parent->nHeight<0 ||
        parent->nHeight==std::numeric_limits<int>::max())
        return false;
    if (shared.enabled) {
        activation=shared.burnActivationHeight;
        amountHeight=shared.amountActivationHeight;
    } else if (!gArgs.GetBoolArg("-vineconenforce",false) ||
        params.NetworkIDString()!=CBaseChainParams::REGTEST ||
        !Number("-vineconburnheight",p.activation,
                std::numeric_limits<int>::max()-1,activation) ||
        !Number("-vineconamountheight",p.activation,
                std::numeric_limits<int>::max()-1,amountHeight) ||
        activation<amountHeight) {
        return false;
    }

    if (result.height<activation) {
        output=result;
        return true;
    }

    bool amountsActive=false;
    if (!EconomicAmountActive(parent,params,p,amountsActive) ||
        !amountsActive)
        return false;
    int64_t cutoffHeight=0;
    if (!SelectionCutoff(parent,p,cutoffHeight))
        return false;
    const CBlockIndex* cutoff=parent->GetAncestor(int(cutoffHeight));
    const uint256 genesis=params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(
        genesis,p.issuer,p.window,p.anchorAge),frozen=initial;
    const vinparticipation::BlockReader reader=
        [&params](const CBlockIndex& index,CBlock& block) {
            return ReadBlockFromDisk(block,&index,params.GetConsensus());
        };
    vineconomics::Values values;
    if (!cutoff || !ReplayThrough(cutoff,initial,reader,p,frozen) ||
        !FrozenEconomicValues(parent,frozen,params,values))
        return false;
    result.amounts=values.burns;
    output=result;
    handled=true;
    return true;
}

bool ConfiguredSubsidy(
    const CBlockIndex* parent,const CChainParams& params,
    CAmount& subsidy,bool& handled)
{
    LOCK(cs_main);
    handled=false;
    Policy p;
    if (!ReadPolicy(params,p) ||
        !EconomicAmountActive(parent,params,p,handled))
        return false;
    if (!handled) return true;

    int64_t cutoffHeight=0;
    if (!SelectionCutoff(parent,p,cutoffHeight))
        return false;
    const CBlockIndex* cutoff=parent->GetAncestor(int(cutoffHeight));
    const uint256 genesis=params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(
        genesis,p.issuer,p.window,p.anchorAge),frozen=initial;
    const vinparticipation::BlockReader reader=
        [&params](const CBlockIndex& index,CBlock& block) {
            return ReadBlockFromDisk(block,&index,params.GetConsensus());
        };
    if (!cutoff || !ReplayThrough(cutoff,initial,reader,p,frozen))
        return false;
    vineconomics::Values values;
    if (!FrozenEconomicValues(parent,frozen,params,values) ||
        !MoneyRange(values.subsidy))
        return false;
    subsidy=values.subsidy;
    return true;
}

bool EconomicValues(
    const CBlockIndex* parent,uint64_t accounts,
    const CChainParams& params,vineconomics::Values& output,bool& locked)
{
    LOCK(cs_main);
    Policy p;
    CPubKey authority;
    if (!EconomicEnforced(params) ||
        !ReadPolicy(params,p) || !p.enabled || !parent ||
        parent->nHeight<0 ||
        parent->nHeight==std::numeric_limits<int>::max() ||
        !EconomicAuthority(params,authority))
        return false;
    vineconomics::Bounds bounds;
    std::vector<vineconomics::Stage> initial;
    int64_t minimumDelay=0,maximumDelay=0;
    if (!EconomicConfiguration(
            params,bounds,initial,minimumDelay,maximumDelay))
        return false;
    vineconomicchain::Snapshot current(
        params.GetConsensus().hashGenesisBlock,authority,
        bounds,initial,minimumDelay,maximumDelay);
    vineconomics::Values value;
    const int64_t height=int64_t(parent->nHeight)+1;
    if (!EconomicThrough(parent,params,p,current) ||
        !current.policy.At(height,accounts,value))
        return false;
    output=value;
    locked=current.policy.LockedAt(height);
    return true;
}

bool CheckTemplateRecords(const CBlock& block, const CBlockIndex* parent,
                          const CChainParams& params)
{
    AssertLockHeld(cs_main);
    Policy p;
    if (!ReadPolicy(params, p)) return false;
    if (!p.enabled) return true;
    if (!parent || !parent->phashBlock || parent->nHeight < 0 ||
        parent->nHeight == std::numeric_limits<int>::max())
        return false;

    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(
        genesis, p.issuer, p.window, p.anchorAge);
    vinparticipation::ReplayState current = initial;
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& historical) {
            return ReadBlockFromDisk(
                historical, &index, params.GetConsensus());
        };
    if (parent->nHeight == 0) {
        if (parent->GetBlockHash() != genesis || parent->pprev)
            return false;
    } else if (!ReplayThrough(parent, initial, reader, p, current)) {
        return false;
    }

    // Assembly may still have its null coinbase placeholder and unset header.
    // Normalize only this private copy for the existing record-admission API.
    CBlock candidate = block;
    if (!candidate.vtx.empty() && !candidate.vtx.front())
        candidate.vtx.erase(candidate.vtx.begin());
    if (candidate.vtx.empty()) return false;
    for (const auto& tx : candidate.vtx)
        if (!tx) return false;
    candidate.hashPrevBlock = parent->GetBlockHash();
    candidate.nHeight = uint32_t(parent->nHeight + 1);
    candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
    candidate.fChecked = false;
    return CheckEconomicRecords(candidate, parent, params, p) &&
        CheckRewardRecords(candidate, parent, params, p) &&
        vinparticipation::AppendAcceptedBlock(
            current, int64_t(parent->nHeight) + 1,
            candidate, candidate.GetHash());
}

bool CheckCandidate(const CBlock& block, const CBlockIndex* parent,
                    const CChainParams& params, CValidationState& state)
{
    Policy p;
    if (!ReadPolicy(params, p))
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-policy");
    if (!p.enabled) return true;
    if (!parent || !parent->phashBlock)
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");

    CBlock contextual = block;
    if (!BindHeight(contextual, parent))
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
    if (!CheckEconomicRecords(contextual, parent, params, p))
        return state.DoS(100, false, REJECT_INVALID,
                         "bad-vin-economics");
    if (!CheckRewardRecords(contextual, parent, params, p))
        return state.DoS(100, false, REJECT_INVALID,
                         "bad-vin-qp-reward");
    bool payoutHandled = false;
    if (!CheckPayouts(contextual, parent, params, state, payoutHandled))
        return false;
    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(genesis, p.issuer, p.window, p.anchorAge);
    vinparticipation::ReplayState current = initial;
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& historical) {
            return ReadBlockFromDisk(historical, &index, params.GetConsensus());
        };

    if (parent->nHeight == 0) {
        if (parent->pprev || parent->GetBlockHash() != genesis)
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
    } else if (!ReplayThrough(parent, initial, reader, p, current)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
    }

    if (int64_t(parent->nHeight) + 1 >= p.activation) {
        int64_t cutoffHeight = 0;
        if (!SelectionCutoff(parent, p, cutoffHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
        const CBlockIndex* cutoff = parent->GetAncestor(static_cast<int>(cutoffHeight));
        vinparticipation::ReplayState frozen = initial;
        if (!cutoff || !ReplayThrough(cutoff, initial, reader, p, frozen))
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
        // Authorization uses parent state, before candidate updates take effect.
        const uint256 seed = lottery::Seed(parent->GetBlockHash(),
            lottery::SlotFromHeight(parent->nHeight + 1,
                                    params.GenesisBlock().nTime));

        int authorizationCount = int(p.winners);
        bool accountPayouts = false;
        if (!PayoutActive(parent, p, accountPayouts))
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-policy");
        if (accountPayouts) {
            std::vector<uint64_t> selected;
            vinproducer::Proof proof;
            uint256 unsignedCommitment;
            if (!SelectConfiguredAccounts(
                    parent, frozen, params, p, seed, selected,
                    &authorizationCount) ||
                authorizationCount < 1 ||
                !vinproducer::ExtractProof(contextual, proof, unsignedCommitment) ||
                std::find(selected.begin(), selected.end(), proof.account) ==
                    selected.end())
                return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
        }

        if (!vinblocksmith::VerifyBranchBoundAuthorization(
                parent, frozen, current, contextual, genesis, seed,
                cutoffHeight, authorizationCount))
            return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-producer");
    }

    // VIN_QP_CANDIDATE_RECORD_ADMISSION_V1
    // Validate all candidate records on a private copy before accepting the block.
    // Registration/evidence admission also applies before producer activation.
    if (!vinparticipation::AppendAcceptedBlock(
            current, int64_t(parent->nHeight) + 1,
            contextual, contextual.GetHash()))
        return state.DoS(100, false, REJECT_INVALID, "bad-vin-qp-records");
    return true;
}

bool FinalizeTemplate(CBlock& block, const CBlockIndex* parent,
                      const CChainParams& params)
{
    Policy p;
    if (!ReadPolicy(params, p)) return false;
    if (!p.enabled) return true;
    if (!parent) return false;
    if (int64_t(parent->nHeight) + 1 < p.activation) {
        // VIN_QP_PREACTIVATION_TEMPLATE_MERKLE_V1
        // Record admission also runs during the assembler's self-check.
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.fChecked = false;
        return true;
    }
    CBlock candidate = block;
    unsigned extra = 0;
    IncrementExtraNonce(&candidate, parent, extra);
    if (!params.MineBlocksOnDemand())
        candidate.nTime = lottery::ClampTimeToSlot(
            parent->nHeight + 1, params.GenesisBlock().nTime,
            candidate.GetBlockTime(), parent->GetMedianTimePast());
    if (!SignFinal(candidate, parent, params)) return false;
    block = std::move(candidate);
    return true;
}

bool PrepareWallet(CBlock& block, const CBlockIndex* parent,
                   const CChainParams& params)
{
    Policy p;
    if (!ReadPolicy(params, p)) return false;
    if (!p.enabled) return true;
    if (!parent) return false;
    if (int64_t(parent->nHeight) + 1 < p.activation) return true;
    CBlock candidate = block;
    vinproducer::Proof proof;
    uint256 commitment;
    if (!BindHeight(candidate, parent) ||
        !vinproducer::ExtractProof(candidate, proof, commitment)) return false;
    CMutableTransaction coinbase(*candidate.vtx[0]);
    coinbase.vout.pop_back();
    candidate.vtx[0] = MakeTransactionRef(std::move(coinbase));
    candidate.hashMerkleRoot = BlockMerkleRoot(candidate);
    candidate.fChecked = false;
    block = std::move(candidate);
    return true;
}

bool FinalizeWallet(CBlock& block, const CBlockIndex* parent,
                    const CChainParams& params)
{
    return SignFinal(block, parent, params);
}

bool CanProduce(const CBlockIndex* parent, const CChainParams& params)
{
    AssertLockHeld(cs_main);
    Policy p;
    if (!ReadPolicy(params, p) || !p.enabled || !parent ||
        parent->nHeight < 0 ||
        parent->nHeight == std::numeric_limits<int>::max() ||
        int64_t(parent->nHeight) + 1 < p.activation) return false;

    int64_t cutoffHeight = 0;
    if (!SelectionCutoff(parent, p, cutoffHeight)) return false;
    int64_t account = 0;
    CKey key;
    if (!Number("-vinqpaccount", 1, std::numeric_limits<int64_t>::max(), account) ||
        !ReadSigningKey(key)) return false;
    const uint160 node = lottery::IdFromScript(
        GetScriptForDestination(key.GetPubKey().GetID()));
    const uint256 genesis = params.GetConsensus().hashGenesisBlock;
    vinparticipation::ReplayState initial(genesis, p.issuer, p.window, p.anchorAge);
    vinparticipation::ReplayState frozen = initial, current = initial;
    const vinparticipation::BlockReader reader =
        [&params](const CBlockIndex& index, CBlock& block) {
            return ReadBlockFromDisk(block, &index, params.GetConsensus());
        };
    const CBlockIndex* cutoff =
        parent->GetAncestor(static_cast<int>(cutoffHeight));
    uint256 frozenRoot, currentRoot;
    if (!cutoff || !cutoff->phashBlock ||
        !ReplayThrough(cutoff, initial, reader, p, frozen) ||
        !ReplayThrough(parent, initial, reader, p, current) ||
        !frozen.Commitment(frozenRoot) ||
        !current.Commitment(currentRoot) ||
        frozen.Height() != cutoffHeight ||
        frozen.TipHash() != cutoff->GetBlockHash() ||
        current.Height() != parent->nHeight ||
        current.TipHash() != parent->GetBlockHash())
        return false;
    const uint256 seed = lottery::Seed(parent->GetBlockHash(),
        lottery::SlotFromHeight(parent->nHeight + 1, params.GenesisBlock().nTime));
    std::vector<uint64_t> selected;
    std::vector<vinparticipation::Entry> eligible;
    if (!SelectConfiguredAccounts(parent, frozen, params, p, seed, selected) ||
        std::find(selected.begin(), selected.end(), uint64_t(account)) == selected.end() ||
        !current.Eligible(eligible)) return false;
    return std::any_of(eligible.begin(), eligible.end(),
        [&](const vinparticipation::Entry& entry) {
            return entry.accountId == uint64_t(account) && entry.nodeId == node;
        });
}

}
