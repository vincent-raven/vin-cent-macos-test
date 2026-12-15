#ifndef VIN_ECONOMIC_PROFILE_H
#define VIN_ECONOMIC_PROFILE_H
#include "vineconomics.h"
#include "chainparams.h"

namespace vineconomics {
// Development profile only; never an implicit production activation.
inline Bounds RegtestBounds()
{
    Bounds b;
    b.maximumSubsidy=20000*ATOMS_PER_VIN;
    b.maximumRecipients=1024;
    b.maximumStages=16;
    b.minimumBurns.fill(1);
    b.maximumBurns.fill(10000*ATOMS_PER_VIN);
    return b;
}
inline std::vector<Stage> RegtestStages(const CChainParams& params)
{
    Values a;
    a.subsidy=5000*ATOMS_PER_VIN;
    a.recipients=1;
    a.burns={{
        params.IssueAssetBurnAmount(),
        params.ReissueAssetBurnAmount(),
        params.IssueSubAssetBurnAmount(),
        params.IssueUniqueAssetBurnAmount(),
        params.IssueMsgChannelAssetBurnAmount(),
        params.IssueQualifierAssetBurnAmount(),
        params.IssueSubQualifierAssetBurnAmount(),
        params.IssueRestrictedAssetBurnAmount(),
        params.AddNullQualifierTagBurnAmount()
    }};
    Values b=a; b.recipients=2;
    Values c=b; c.burns[SUBASSET]=80*ATOMS_PER_VIN;
    Values d=c; d.subsidy=7000*ATOMS_PER_VIN;
    return {{0,a},{2,b},{3,c},{4,d}};
}
}
#endif
