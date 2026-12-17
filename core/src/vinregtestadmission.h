#ifndef VINCENT_VINREGTESTADMISSION_H
#define VINCENT_VINREGTESTADMISSION_H
class CBlock;
class CBlockIndex;
class CChainParams;
class CValidationState;

// Caller holds cs_main. Enabled for one private regtest parent only.
bool CheckRegtestDrawProducer(const CBlock&, const CBlockIndex*, const CChainParams&, CValidationState&);
#endif
