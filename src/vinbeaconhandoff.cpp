
#include "vinbeaconhandoff.h"

#include <limits>

namespace vinbeacon {

AuthorityMachine::AuthorityMachine(
    const HandoffPolicy& policy)
    : policy_(policy),
      phase_(AuthorityPhase::Uninitialized),
      lastHeight_(0)
{
    if (policy_.firstHeight < 1 ||
        policy_.activationHeight <= policy_.firstHeight ||
        policy_.activationHeight ==
            std::numeric_limits<int64_t>::max()) {
        phase_ = AuthorityPhase::Halted;
        return;
    }

    lastHeight_ = policy_.firstHeight - 1;
}

bool AuthorityMachine::Apply(
    int64_t height,
    bool authenticatedHandoff)
{
    if (phase_ == AuthorityPhase::Halted)
        return false;

    if (lastHeight_ == std::numeric_limits<int64_t>::max() ||
        height != lastHeight_ + 1) {
        phase_ = AuthorityPhase::Halted;
        return false;
    }

    if (height < policy_.activationHeight) {
        // A handoff before its predetermined height
        // is not allowed, even if purportedly signed.
        if (authenticatedHandoff) {
            phase_ = AuthorityPhase::Halted;
            return false;
        }

        phase_ = AuthorityPhase::Bootstrap;
    } else if (height == policy_.activationHeight) {
        // No transition evidence means no authorization.
        // The bootstrap issuer cannot be restored.
        if (!authenticatedHandoff) {
            phase_ = AuthorityPhase::Halted;
            return false;
        }

        phase_ = AuthorityPhase::Decentralized;
    } else {
        // Later blocks cannot repeat or replace handoff.
        if (phase_ != AuthorityPhase::Decentralized ||
            authenticatedHandoff) {
            phase_ = AuthorityPhase::Halted;
            return false;
        }
    }

    lastHeight_ = height;
    return true;
}

AuthorityPhase AuthorityMachine::Phase() const
{
    return phase_;
}

int64_t AuthorityMachine::LastHeight() const
{
    return lastHeight_;
}

bool AuthorityMachine::BootstrapMayAuthorize() const
{
    return phase_ == AuthorityPhase::Bootstrap;
}

bool AuthorityMachine::CommitteeMayAuthorize() const
{
    return phase_ == AuthorityPhase::Decentralized;
}

} // namespace vinbeacon
