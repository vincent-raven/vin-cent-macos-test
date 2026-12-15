#include "vinassetpermissions.h"
#include "vineconomicburn.h"
#include "assets/assets.h"
#include "base58.h"
#include "primitives/transaction.h"
#include "script/standard.h"

namespace vinassetburn {
namespace {
bool Index(const AssetType& type,size_t& output)
{
    switch (type) {
    case AssetType::ROOT: output=vineconomics::ISSUE; break;
    case AssetType::REISSUE: output=vineconomics::REISSUE; break;
    case AssetType::SUB: output=vineconomics::SUBASSET; break;
    case AssetType::UNIQUE: output=vineconomics::UNIQUE; break;
    case AssetType::MSGCHANNEL: output=vineconomics::CHANNEL; break;
    case AssetType::QUALIFIER: output=vineconomics::QUALIFIER; break;
    case AssetType::SUB_QUALIFIER: output=vineconomics::SUBQUALIFIER; break;
    case AssetType::RESTRICTED: output=vineconomics::RESTRICTED; break;
    case AssetType::NULL_ADD_QUALIFIER: output=vineconomics::TAG; break;
    default: return false;
    }
    return true;
}
}

bool CheckDeferredOutput(const CTxOut& output,const AssetType& type,
                         int count,const Policy& policy)
{
    size_t index=0;
    if (count<1 || !Index(type,index) ||
        output.nValue<=0 || !MoneyRange(output.nValue))
        return false;
    CTxDestination destination;
    return ExtractDestination(output.scriptPubKey,destination) &&
           IsValidDestination(destination) &&
           EncodeDestination(destination)==policy.addresses[index];
}

bool Amount(const Policy& policy,const AssetType& type,
            int count,CAmount& output)
{
    size_t index=0;
    if (count<1 || !Index(type,index))
        return false;
    const CAmount unit=policy.amounts[index];
    if (unit<=0 || !MoneyRange(unit) ||
        CAmount(count)>MAX_MONEY/unit)
        return false;
    output=unit*CAmount(count);
    return true;
}

bool CheckOutput(const CTxOut& output,const AssetType& type,
                 int count,const Policy& policy)
{
    size_t index=0;
    CAmount expected=0;
    if (!Index(type,index) || !Amount(policy,type,count,expected) ||
        output.nValue!=expected)
        return false;
    CTxDestination destination;
    return ExtractDestination(output.scriptPubKey,destination) &&
           IsValidDestination(destination) &&
           EncodeDestination(destination)==policy.addresses[index];
}
}

namespace vinassetburn {
bool CheckIssue(const CTxOut& output,const AssetType& type,
                int count,const Policy* policy)
{
    if (!policy) return ::CheckIssueBurnTx(output,type,count);
    if (type==AssetType::REISSUE || type==AssetType::VOTE ||
        type==AssetType::OWNER || type==AssetType::INVALID)
        return false;
    if (policy->deferAmounts) {
        // VIN defers root amounts here; accepted-parent validation enforces them.
        if (type==AssetType::ROOT && !VinPermissionlessAssets(GetParams()))
            return ::CheckIssueBurnTx(output,type,count);
        return CheckDeferredOutput(output,type,count,*policy);
    }
    return CheckOutput(output,type,count,*policy);
}
bool CheckReissue(const CTxOut& output,const Policy* policy)
{
    if (policy && policy->deferAmounts)
        return CheckDeferredOutput(output,AssetType::REISSUE,1,*policy);
    return policy ? CheckOutput(output,AssetType::REISSUE,1,*policy)
                  : ::CheckReissueBurnTx(output);
}
}
