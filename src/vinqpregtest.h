#include "amount.h"
#include <cstdint>
#ifndef VINCENT_VINQPREGTEST_H
#define VINCENT_VINQPREGTEST_H
class CWallet;
class CConnman;
class CScript;
class CBlock;
class CBlockIndex;
class CChainParams;
class CValidationState;

// Explicit opt-in regtest prototype. Selection uses a fixed cutoff
// or a configured depth behind the accepted parent.
// Bootstrap seed only; not production qualification or beacon activation.
namespace vinqpregtest {
// Checks records in an unfinished template against accepted parent state.
// The temporary candidate state is discarded; no producer proof is required.
// Caller holds cs_main.
bool CheckTemplateRecords(const CBlock& block, const CBlockIndex* parent,
                          const CChainParams& params);

bool CheckCandidate(const CBlock&, const CBlockIndex*,
                    const CChainParams&, CValidationState&);
bool FinalizeTemplate(CBlock&, const CBlockIndex*, const CChainParams&);
bool PrepareWallet(CBlock&, const CBlockIndex*, const CChainParams&);
bool FinalizeWallet(CBlock&, const CBlockIndex*, const CChainParams&);
// Caller must hold cs_main. False includes disabled/invalid policy.
bool CanProduce(const CBlockIndex*, const CChainParams&);

// Explicit -vinqppayoutheight activates account-bound regtest payouts.
// handled=false retains the existing legacy path.
bool ApplyPayouts(CBlock&, const CBlockIndex*, const CChainParams&,
                  CAmount subsidy, CAmount fees, bool& handled);
bool CheckPayouts(const CBlock&, const CBlockIndex*, const CChainParams&,
                  CValidationState&, bool& handled);

// Uses accepted parent history only; caller holds cs_main.
bool RewardDestination(const CBlockIndex*, uint64_t account,
                       const CChainParams&, CScript&);
// Opt-in regtest activity publication. Locks chain and wallet internally.
// True means a new transaction was committed and is present in the mempool.
bool PublishParticipation(CWallet*, CConnman*, const CChainParams&);
}
namespace vineconomics { struct Values; }
namespace vinqpregtest {
bool EconomicValues(const CBlockIndex*,uint64_t,const CChainParams&,
                    vineconomics::Values&,bool&);
}
namespace vinqpregtest {
bool ConfiguredSubsidy(const CBlockIndex*,const CChainParams&,
                       CAmount&,bool&);
}
namespace vinassetburn { struct Policy; }
namespace vinqpregtest {
bool ConfiguredBurnPolicy(const CBlockIndex*,const CChainParams&,
                          vinassetburn::Policy&,bool&);
}
class CTransaction;
namespace vinqpregtest {
bool CheckAssetTransaction(const CTransaction&,const CBlockIndex*,
                           const CChainParams&,CValidationState&);
}

namespace vinqpregtest {
bool CheckAssetStructure(
    const CTransaction&,CValidationState&,const CChainParams&,
    bool,bool,bool);
bool CheckAssetAdmission(
    const CTransaction&,const CBlockIndex*,const CChainParams&,
    CValidationState&,bool,bool,bool);
}

enum class AssetType;
class CTxOut;
namespace vinqpregtest {
// Wallet-only quote: resolves the accepted tip under cs_main.
// This quote does not grant permission to issue an asset.
bool WalletBurnOutput(const AssetType&,int,CTxOut&);
}
namespace vinqpregtest {
// Whether asset admission must resolve the accepted-parent burn policy.
bool UsesScheduledAssetBurns(const CChainParams&);
}
#endif
