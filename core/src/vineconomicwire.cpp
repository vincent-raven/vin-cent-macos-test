#include "vineconomicwire.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace vineconomics {
namespace {
const unsigned char MAGIC[] = {'V','N','E','C'};

void Put(std::vector<unsigned char>& bytes, uint64_t value,
         unsigned width)
{
    for (unsigned i=0; i<width; ++i)
        bytes.push_back(static_cast<unsigned char>(value >> (8*i)));
}

uint64_t Get(const std::vector<unsigned char>& bytes,
             std::size_t& position, unsigned width)
{
    uint64_t value=0;
    for (unsigned i=0; i<width; ++i)
        value |= uint64_t(bytes[position++]) << (8*i);
    return value;
}

bool PositiveAmount(const std::vector<unsigned char>& bytes,
                    std::size_t& position, int64_t& amount)
{
    const uint64_t raw=Get(bytes,position,8);
    if (raw==0 || raw>uint64_t(std::numeric_limits<int64_t>::max()))
        return false;
    amount=static_cast<int64_t>(raw);
    return true;
}
}

bool EncodeUpdate(const Update& update,
                  std::vector<unsigned char>& output)
{
    if (update.genesis.IsNull() || update.sequence==0 ||
        update.effectiveHeight<=0 || update.stages.empty() ||
        update.stages.size()>MAX_WIRE_STAGES ||
        update.signature.size()!=65)
        return false;

    std::vector<unsigned char> bytes;
    bytes.reserve(120+92*update.stages.size());
    bytes.insert(bytes.end(),MAGIC,MAGIC+4);
    bytes.push_back(1);
    bytes.insert(bytes.end(),update.genesis.begin(),update.genesis.end());
    Put(bytes,update.sequence,8);
    Put(bytes,uint64_t(update.effectiveHeight),8);
    bytes.push_back(update.lock ? 1 : 0);
    bytes.push_back(static_cast<unsigned char>(update.stages.size()));

    for (const Stage& stage:update.stages) {
        if (stage.values.subsidy<=0 || stage.values.recipients==0)
            return false;
        Put(bytes,stage.minimumAccounts,8);
        Put(bytes,uint64_t(stage.values.subsidy),8);
        Put(bytes,stage.values.recipients,4);
        for (const int64_t burn:stage.values.burns) {
            if (burn<=0) return false;
            Put(bytes,uint64_t(burn),8);
        }
    }
    bytes.insert(bytes.end(),update.signature.begin(),update.signature.end());
    output.swap(bytes);
    return true;
}

bool DecodeUpdate(const std::vector<unsigned char>& bytes,
                  Update& output)
{
    if (bytes.size()<212 || bytes.size()>MAX_UPDATE_BYTES ||
        !std::equal(MAGIC,MAGIC+4,bytes.begin()) || bytes[4]!=1)
        return false;

    // Offsets follow the fixed v1 header. Exact size is checked
    // before decoding any variable-count stage fields.
    const std::size_t count=bytes[54];
    if (count==0 || count>MAX_WIRE_STAGES ||
        bytes.size()!=120+92*count || bytes[53]>1)
        return false;

    Update result;
    std::copy(bytes.begin()+5,bytes.begin()+37,result.genesis.begin());
    std::size_t position=37;
    result.sequence=Get(bytes,position,8);
    if (!PositiveAmount(bytes,position,result.effectiveHeight))
        return false;
    result.lock=Get(bytes,position,1)!=0;
    Get(bytes,position,1);
    result.stages.reserve(count);

    for (std::size_t i=0; i<count; ++i) {
        Stage stage;
        stage.minimumAccounts=Get(bytes,position,8);
        if (!PositiveAmount(bytes,position,stage.values.subsidy))
            return false;
        stage.values.recipients=static_cast<uint32_t>(
            Get(bytes,position,4));
        if (stage.values.recipients==0) return false;
        for (int64_t& burn:stage.values.burns)
            if (!PositiveAmount(bytes,position,burn))
                return false;
        result.stages.push_back(stage);
    }

    result.signature.assign(bytes.begin()+position,bytes.end());
    std::vector<unsigned char> canonical;
    if (!EncodeUpdate(result,canonical) || canonical!=bytes)
        return false;
    output=std::move(result);
    return true;
}

bool MakeUpdateScript(const Update& update, CScript& output)
{
    std::vector<unsigned char> bytes;
    if (!EncodeUpdate(update,bytes)) return false;
    CScript result;
    result << OP_RETURN << bytes;
    output=std::move(result);
    return true;
}

bool ParseUpdateScript(const CScript& script, Update& output)
{
    if (script.size()>MAX_UPDATE_BYTES+4) return false;
    CScript::const_iterator position=script.begin();
    opcodetype opcode;
    std::vector<unsigned char> bytes;
    if (!script.GetOp(position,opcode) || opcode!=OP_RETURN ||
        !script.GetOp(position,opcode,bytes) ||
        position!=script.end())
        return false;

    Update result;
    CScript canonical;
    if (!DecodeUpdate(bytes,result) ||
        !MakeUpdateScript(result,canonical) || canonical!=script)
        return false;
    output=std::move(result);
    return true;
}

} // namespace vineconomics
