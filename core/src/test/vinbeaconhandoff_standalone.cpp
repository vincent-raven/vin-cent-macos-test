
// VIN_COMMITTEE_HANDOFF_REGRESSION_V1
//
// Pure policy tests only.
// Does NOT verify a threshold signature, validate a chain,
// authenticate an actual handoff record, or activate consensus.

#include "vinbeaconhandoff.h"

#include <iostream>

static int checks = 0;
static int failures = 0;

static void check(bool condition, const char* label)
{
    ++checks;

    if (!condition)
        ++failures;

    std::cout << (condition ? "PASS: " : "FAIL: ")
              << label << '\n';
}

int main()
{
    using namespace vinbeacon;

    const HandoffPolicy policy{1, 3};

    AuthorityMachine initial(policy);

    check(initial.Phase() == AuthorityPhase::Uninitialized &&
          !initial.BootstrapMayAuthorize() &&
          !initial.CommitteeMayAuthorize(),
          "no authority before first accepted height");

    check(initial.Apply(1, false) &&
          initial.BootstrapMayAuthorize(),
          "bootstrap authorized at height one");

    check(initial.Apply(2, false) &&
          initial.BootstrapMayAuthorize(),
          "bootstrap authorized before transition");

    AuthorityMachine early(policy);

    check(!early.Apply(1, true),
          "premature handoff rejected");

    check(early.Phase() == AuthorityPhase::Halted &&
          !early.BootstrapMayAuthorize(),
          "premature handoff halts authorization");

    AuthorityMachine missing(policy);
    missing.Apply(1, false);
    missing.Apply(2, false);

    check(!missing.Apply(3, false),
          "missing handoff at activation rejected");

    check(missing.Phase() == AuthorityPhase::Halted &&
          !missing.BootstrapMayAuthorize() &&
          !missing.CommitteeMayAuthorize(),
          "missing handoff cannot restore bootstrap");

    AuthorityMachine successful(policy);

    check(successful.Apply(1, false),
          "valid history begins");

    check(successful.Apply(2, false),
          "valid bootstrap history continues");

    check(successful.Apply(3, true) &&
          successful.Phase() ==
              AuthorityPhase::Decentralized,
          "authenticated handoff activates decentralized phase");

    check(!successful.BootstrapMayAuthorize(),
          "bootstrap authority removed after handoff");

    check(successful.CommitteeMayAuthorize(),
          "committee authority active after handoff");

    check(successful.Apply(4, false),
          "post-handoff height accepted");

    check(successful.Phase() ==
              AuthorityPhase::Decentralized &&
          !successful.BootstrapMayAuthorize(),
          "decentralized authority persists");

    check(!successful.Apply(5, true),
          "repeated handoff rejected");

    check(successful.Phase() == AuthorityPhase::Halted &&
          !successful.BootstrapMayAuthorize(),
          "repeated handoff cannot restore bootstrap");

    AuthorityMachine skipped(policy);

    check(!skipped.Apply(2, false),
          "skipped first height rejected");

    check(skipped.Phase() == AuthorityPhase::Halted,
          "skipped height fails closed");

    AuthorityMachine duplicate(policy);
    duplicate.Apply(1, false);

    check(!duplicate.Apply(1, false),
          "duplicate height rejected");

    AuthorityMachine retrograde(policy);
    retrograde.Apply(1, false);
    retrograde.Apply(2, false);

    check(!retrograde.Apply(1, false),
          "retrograde height rejected");

    AuthorityMachine invalidEqual({1, 1});

    check(invalidEqual.Phase() == AuthorityPhase::Halted,
          "activation at first height rejected");

    AuthorityMachine invalidZero({0, 3});

    check(invalidZero.Phase() == AuthorityPhase::Halted,
          "zero first height rejected");

    check(!missing.Apply(4, true) &&
          missing.Phase() == AuthorityPhase::Halted,
          "late handoff cannot recover failed transition");

    check(!successful.Apply(6, false) &&
          successful.Phase() == AuthorityPhase::Halted,
          "halted machine cannot resume without fresh replay");

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return checks == 24 && failures == 0 ? 0 : 1;
}
