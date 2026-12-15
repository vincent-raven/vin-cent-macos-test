
#ifndef VIN_BEACON_HANDOFF_H
#define VIN_BEACON_HANDOFF_H

#include <cstdint>

namespace vinbeacon {

// VIN_COMMITTEE_AUTHORITY_HANDOFF_V1
//
// Non-enforcing, deterministic policy state machine.
//
// The caller MUST independently authenticate the handoff.
// Passing authenticatedHandoff=true is an assertion by the
// caller, NOT cryptographic verification performed here.
//
// The handoff activation height is trusted immutable policy.
// Missing, early, repeated, or invalid handoff fails closed.
// Once decentralized, bootstrap authority never returns.

enum class AuthorityPhase {
    Uninitialized,
    Bootstrap,
    Decentralized,
    Halted
};

struct HandoffPolicy {
    int64_t firstHeight = 1;
    int64_t activationHeight = 0;
};

class AuthorityMachine {
public:
    explicit AuthorityMachine(const HandoffPolicy& policy);

    // Process strictly consecutive accepted heights.
    // authenticatedHandoff must be established externally.
    bool Apply(int64_t height, bool authenticatedHandoff);

    AuthorityPhase Phase() const;
    int64_t LastHeight() const;

    bool BootstrapMayAuthorize() const;
    bool CommitteeMayAuthorize() const;

private:
    HandoffPolicy policy_;
    AuthorityPhase phase_;
    int64_t lastHeight_;
};

} // namespace vinbeacon

#endif
