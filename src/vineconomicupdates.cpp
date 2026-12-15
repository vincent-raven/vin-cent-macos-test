#include "vineconomicupdates.h"

#include "hash.h"
#include "key.h"

#include <string>

namespace vineconomics {
namespace {
constexpr std::size_t MAX_UPDATE_STAGES = 64;

bool Shape(const Update& update)
{
    return !update.genesis.IsNull() && update.sequence != 0 &&
           update.effectiveHeight > 0 && !update.stages.empty() &&
           update.stages.size() <= MAX_UPDATE_STAGES;
}
}

uint256 UpdateDigest(const Update& update)
{
    CHashWriter hash(SER_GETHASH, 0);
    hash << std::string("VIN-CENT/ECONOMIC-UPDATE-V1")
         << uint8_t(1) << update.genesis << update.sequence
         << update.effectiveHeight << uint8_t(update.lock)
         << uint64_t(update.stages.size());

    for (const Stage& stage : update.stages) {
        hash << stage.minimumAccounts << stage.values.subsidy
             << stage.values.recipients;
        for (const int64_t burn : stage.values.burns)
            hash << burn;
    }
    return hash.GetHash();
}

bool SignUpdate(Update& update, const CKey& key)
{
    if (!Shape(update) || !key.IsValid())
        return false;
    std::vector<unsigned char> signature;
    if (!key.SignCompact(UpdateDigest(update), signature))
        return false;
    update.signature.swap(signature);
    return true;
}

bool VerifyUpdate(const Update& update, const uint256& genesis,
                  const CPubKey& authority, const Bounds& bounds)
{
    if (!Shape(update) || update.genesis != genesis ||
        !authority.IsValid() || update.signature.size() != 65 ||
        !Validate(update.stages, bounds))
        return false;

    CPubKey recovered;
    return recovered.RecoverCompact(UpdateDigest(update), update.signature) &&
           recovered == authority;
}

UpdateState::UpdateState(
    const uint256& genesis, const CPubKey& authority,
    const Bounds& bounds, const std::vector<Stage>& initial,
    int64_t minimumDelay, int64_t maximumDelay)
    : genesis_(genesis), authority_(authority), bounds_(bounds),
      initial_(initial), minimumDelay_(minimumDelay),
      maximumDelay_(maximumDelay)
{
    valid_ = !genesis_.IsNull() && authority_.IsValid() &&
             minimumDelay_ >= 1 && maximumDelay_ >= minimumDelay_ &&
             bounds_.maximumStages <= MAX_UPDATE_STAGES &&
             Validate(initial_, bounds_);
}

uint64_t UpdateState::Sequence() const
{
    return history_.empty() ? 0 : history_.back().sequence;
}

bool UpdateState::UpdatesClosed() const
{
    // Acceptance of a lock closes scheduling immediately.
    // Its economic schedule still waits for the signed effective height.
    return !history_.empty() && history_.back().lock;
}

bool UpdateState::LockedAt(int64_t height) const
{
    return UpdatesClosed() && height >= history_.back().effectiveHeight;
}

bool UpdateState::Apply(const Update& update, int64_t inclusionHeight)
{
    if (!valid_ || UpdatesClosed() || inclusionHeight <= 0 ||
        inclusionHeight < lastInclusion_ ||
        update.sequence <= Sequence() ||
        update.sequence - Sequence() != 1 ||
        !VerifyUpdate(update, genesis_, authority_, bounds_))
        return false;

    // Subtract only after ordering checks, avoiding signed overflow.
    if (update.effectiveHeight <= inclusionHeight)
        return false;
    const int64_t delay = update.effectiveHeight - inclusionHeight;
    if (delay < minimumDelay_ || delay > maximumDelay_)
        return false;

    if (!history_.empty() &&
        inclusionHeight < history_.back().effectiveHeight)
        return false;

    history_.push_back(update);
    lastInclusion_ = inclusionHeight;
    return true;
}

bool UpdateState::At(
    int64_t height, uint64_t qualifiedAccounts, Values& output) const
{
    if (!valid_ || height <= 0)
        return false;
    const std::vector<Stage>* stages = &initial_;
    for (const Update& update : history_) {
        if (update.effectiveHeight > height)
            break;
        stages = &update.stages;
    }
    return Resolve(*stages, bounds_, qualifiedAccounts, output);
}

} // namespace vineconomics
