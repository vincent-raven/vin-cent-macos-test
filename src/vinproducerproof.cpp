#include "vinproducerproof.h"

#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"

#include <string>

namespace vinproducer {
namespace {

uint160 NodeId(const CPubKey& pub)
{
    return Hash160(
        GetScriptForDestination(CKeyID(pub.GetID())));
}

bool FieldsValid(const Proof& p)
{
    return !p.genesis.IsNull() &&
           p.height >= 1 &&
           !p.parent.IsNull() &&
           p.account != 0 &&
           !p.node.IsNull() &&
           !p.candidate.IsNull();
}

} // namespace

uint256 Digest(const Proof& p)
{
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/PRODUCER-PROOF/v1");
    writer << uint8_t(1);
    writer << p.genesis;
    writer << p.height;
    writer << p.parent;
    writer << p.account;
    writer << p.node;
    writer << p.candidate;
    return writer.GetHash();
}

bool Verify(const Proof& p,
            const uint256& expectedGenesis,
            int64_t expectedHeight,
            const uint256& expectedParent,
            const uint256& expectedCandidate)
{
    if (!FieldsValid(p) ||
        p.genesis != expectedGenesis ||
        p.height != expectedHeight ||
        p.parent != expectedParent ||
        p.candidate != expectedCandidate ||
        p.signature.size() != 65 ||
        p.signature[0] < 27 || p.signature[0] > 34)
        return false;

    CPubKey recovered;
    return recovered.RecoverCompact(
        Digest(p), p.signature) &&
        NodeId(recovered) == p.node;
}

bool Sign(Proof& p, const CKey& key)
{
    p.signature.clear();

    if (!FieldsValid(p) || !key.IsValid() ||
        NodeId(key.GetPubKey()) != p.node)
        return false;

    if (!key.SignCompact(Digest(p), p.signature)) {
        p.signature.clear();
        return false;
    }

    if (!Verify(p, p.genesis, p.height,
                p.parent, p.candidate)) {
        p.signature.clear();
        return false;
    }

    return true;
}

} // namespace vinproducer
