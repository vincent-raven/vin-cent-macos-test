#ifndef VIN_ECONOMIC_BURN_H
#define VIN_ECONOMIC_BURN_H

#include "amount.h"
#include "uint256.h"
#include "vineconomics.h"
#include <array>
#include <string>

enum class AssetType;
class CTxOut;

namespace vinassetburn {
struct Policy {
    uint256 parent;
    int64_t height=0;
    bool deferAmounts=false;
    std::array<CAmount,vineconomics::BURN_COUNT> amounts{};
    std::array<std::string,vineconomics::BURN_COUNT> addresses{};
};

// These functions consume caller-supplied context, never chainActive.
bool Amount(const Policy&,const AssetType&,int count,CAmount&);
bool CheckOutput(const CTxOut&,const AssetType&,int count,const Policy&);
}
class CTransaction;
class CValidationState;
namespace vinassetburn {
bool CheckIssue(const CTxOut&,const AssetType&,int,const Policy*);
bool CheckReissue(const CTxOut&,const Policy*);
bool CheckTransaction(const CTransaction&,CValidationState&,
                      bool,bool,bool,const Policy*);
}
#endif
