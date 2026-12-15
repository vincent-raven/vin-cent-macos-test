#include "vinreward.h"
#include "hash.h"
#include "key.h"
#include "script/standard.h"
#include "streams.h"
#include <algorithm>
#include <utility>

namespace vinreward {
namespace {
const unsigned char MAGIC[] = {'V', 'I', 'N', 'R'};
constexpr size_t MAX_DESTINATION = 42;
constexpr size_t MAX_RECORD =
    4 + 1 + 32 + 8 + 8 + 1 + 8 + 1 + MAX_DESTINATION + 1 + 65;

bool Shape(const Record& r)
{
    if (r.genesis.IsNull() || !r.account || !r.sequence ||
        r.effectiveHeight < 1 || r.destination.empty() ||
        r.destination.size() > MAX_DESTINATION)
        return false;
    CTxDestination destination;
    return ExtractDestination(r.destination, destination) &&
           IsValidDestination(destination) &&
           GetScriptForDestination(destination) == r.destination;
}
}

uint256 Digest(const Record& r)
{
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("VIN-CENT/ACCOUNT-REWARD-V1");
    writer << uint8_t(1) << r.genesis << r.account << r.sequence;
    writer << uint8_t(r.enabled) << r.effectiveHeight;
    writer << std::vector<unsigned char>(
        r.destination.begin(), r.destination.end());
    return writer.GetHash();
}

bool Sign(Record& r, const CKey& key)
{
    if (!Shape(r) || !key.IsValid()) return false;
    std::vector<unsigned char> signature;
    if (!key.SignCompact(Digest(r), signature)) return false;
    r.signature = std::move(signature);
    return true;
}

bool Verify(const Record& r, const uint256& genesis, const CPubKey& issuer)
{
    if (!Shape(r) || r.genesis != genesis ||
        !issuer.IsFullyValid() || r.signature.size() != 65)
        return false;
    CPubKey recovered;
    return recovered.RecoverCompact(Digest(r), r.signature) &&
           recovered == issuer;
}

bool Encode(const Record& r, std::vector<unsigned char>& output)
{
    if (!Shape(r) || r.signature.size() != 65) return false;
    CDataStream stream(SER_NETWORK, 0);
    stream << uint8_t(1) << r.genesis << r.account << r.sequence;
    stream << uint8_t(r.enabled) << r.effectiveHeight;
    stream << std::vector<unsigned char>(
        r.destination.begin(), r.destination.end());
    stream << r.signature;
    std::vector<unsigned char> result(MAGIC, MAGIC + 4);
    result.insert(result.end(), stream.begin(), stream.end());
    if (result.size() > MAX_RECORD) return false;
    output.swap(result);
    return true;
}

bool Decode(const std::vector<unsigned char>& bytes, Record& output)
{
    if (bytes.size() < 5 || bytes.size() > MAX_RECORD ||
        !std::equal(MAGIC, MAGIC + 4, bytes.begin()))
        return false;
    try {
        CDataStream stream(
            std::vector<unsigned char>(bytes.begin() + 4, bytes.end()),
            SER_NETWORK, 0);
        Record r;
        uint8_t version = 0, enabled = 0;
        std::vector<unsigned char> destination;
        stream >> version >> r.genesis >> r.account >> r.sequence;
        stream >> enabled >> r.effectiveHeight >> destination >> r.signature;
        if (!stream.empty() || version != 1 || enabled > 1)
            return false;
        r.enabled = enabled != 0;
        r.destination = CScript(destination.begin(), destination.end());
        std::vector<unsigned char> canonical;
        if (!Encode(r, canonical) || canonical != bytes)
            return false;
        output = std::move(r);
        return true;
    } catch (...) {
        return false;
    }
}

bool MakeScript(const Record& r, CScript& output)
{
    std::vector<unsigned char> bytes;
    if (!Encode(r, bytes)) return false;
    output = CScript() << OP_RETURN << bytes;
    return true;
}

bool ParseScript(const CScript& script, Record& output)
{
    if (script.empty() || script[0] != OP_RETURN) return false;
    auto cursor = script.begin() + 1;
    opcodetype opcode;
    std::vector<unsigned char> bytes;
    if (!script.GetOp(cursor, opcode, bytes) || cursor != script.end())
        return false;
    Record r;
    CScript canonical;
    if (!Decode(bytes, r) || !MakeScript(r, canonical) ||
        canonical != script)
        return false;
    output = std::move(r);
    return true;
}

State::State(const uint256& genesisIn, const CPubKey& issuerIn)
    : genesis(genesisIn), issuer(issuerIn)
{
}

bool State::Apply(const std::vector<Record>& updates)
{
    if (genesis.IsNull() || !issuer.IsFullyValid()) return false;
    auto next = records;
    for (const auto& r : updates) {
        if (!Verify(r, genesis, issuer)) return false;
        auto& history = next[r.account];
        if (!history.empty()) {
            const Record& latest = history.back();
            if (r.sequence < latest.sequence) return false;
            if (r.sequence == latest.sequence) {
                if (Digest(r) != Digest(latest)) return false;
                continue;
            }
        }
        history.push_back(r);
    }
    records.swap(next);
    return true;
}

bool State::At(uint64_t account, int64_t height, CScript& output) const
{
    if (!account || height < 1) return false;
    const auto found = records.find(account);
    if (found == records.end()) return false;
    const Record* selected = nullptr;
    for (const auto& r : found->second) {
        if (r.effectiveHeight <= height &&
            (!selected || r.sequence > selected->sequence))
            selected = &r;
    }
    if (!selected || !selected->enabled) return false;
    output = selected->destination;
    return true;
}

}
