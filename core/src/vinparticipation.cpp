#include "vinparticipation.h"

#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"
#include "streams.h"

#include <string>

namespace vinparticipation {
namespace {

bool ValidFields(const Evidence& e)
{
    return !e.genesis.IsNull() &&
           e.accountId != 0 &&
           !e.nodeId.IsNull() &&
           e.authorizationSequence != 0 &&
           !e.authorizationDigest.IsNull() &&
           e.anchorHeight >= 0 &&
           !e.anchorHash.IsNull();
}

uint160 NodeId(const CPubKey& pubkey)
{
    const CScript script =
        GetScriptForDestination(CKeyID(pubkey.GetID()));
    return Hash160(script);
}

} // namespace

uint256 Digest(const Evidence& e)
{
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/PARTICIPATION/v1");
    writer << uint8_t(1);
    writer << e.genesis;
    writer << e.accountId;
    writer << e.nodeId;
    writer << e.authorizationSequence;
    writer << e.authorizationDigest;
    writer << e.anchorHeight;
    writer << e.anchorHash;
    return writer.GetHash();
}

bool VerifySignature(const Evidence& e,
                     const uint256& expectedGenesis)
{
    if (!ValidFields(e) ||
        e.genesis != expectedGenesis ||
        e.signature.size() != 65)
        return false;

    CPubKey recovered;
    if (!recovered.RecoverCompact(Digest(e), e.signature))
        return false;

    return NodeId(recovered) == e.nodeId;
}

bool Sign(Evidence& e, const CKey& key)
{
    e.signature.clear();

    if (!ValidFields(e) || !key.IsValid() ||
        NodeId(key.GetPubKey()) != e.nodeId)
        return false;

    if (!key.SignCompact(Digest(e), e.signature) ||
        !VerifySignature(e, e.genesis)) {
        e.signature.clear();
        return false;
    }

    return true;
}

} // namespace vinparticipation
