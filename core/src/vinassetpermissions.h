#ifndef VIN_ASSETPERMISSIONS_H
#define VIN_ASSETPERMISSIONS_H
#include "chainparams.h"
#include "chainparamsbase.h"

// VIN uses transaction signatures and owner tokens for ordinary assets.
// Inherited network identities keep their existing authorization rules.
inline bool VinPermissionlessAssets(const CChainParams& params)
{
    return params.NetworkIDString() == CBaseChainParams::VINDEV;
}
#endif
