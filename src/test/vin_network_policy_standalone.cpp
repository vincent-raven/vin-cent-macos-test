#include "vinnetworkpolicy.h"
#include <iostream>
#include <limits>

int main()
{
    using namespace vinnetwork;
    int checks = 0, failures = 0;
    auto check = [&](bool ok, const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout << (ok ? "PASS: " : "FAIL: ") << label << '\n';
    };

    QualificationPolicy disabled;
    check(ValidQualificationParameters(disabled),
          "shared profile defaults to disabled");

    auto dirty = disabled;
    dirty.activationHeight = 5;
    check(!ValidQualificationParameters(dirty),
          "disabled profile rejects hidden activation settings");

    QualificationPolicy fixed;
    fixed.enabled = true;
    fixed.activationHeight = 5;
    fixed.fixedCutoffHeight = 3;
    fixed.evidenceWindow = 360;
    fixed.maximumAnchorAge = 360;
    fixed.winnerCount = 1;
    check(ValidQualificationParameters(fixed),
          "fixed-cutoff parameters retain existing numeric bounds");

    auto rolling = fixed;
    rolling.fixedCutoffHeight = 0;
    rolling.freezeDepth = 1;
    check(ValidQualificationParameters(rolling),
          "rolling-cutoff parameters validate independently");

    auto conflict = rolling;
    conflict.fixedCutoffHeight = 1;
    check(!ValidQualificationParameters(conflict),
          "rolling profile rejects a simultaneous fixed cutoff");

    auto early = fixed;
    early.activationHeight = 1;
    check(!ValidQualificationParameters(early),
          "activation requires sufficient parent history");

    auto boundary = rolling;
    boundary.freezeDepth = boundary.activationHeight;
    check(!ValidQualificationParameters(boundary),
          "freeze depth cannot exceed the activation-history boundary");

    auto window = rolling;
    window.evidenceWindow = 4097;
    auto anchor = rolling;
    anchor.maximumAnchorAge = 0;
    check(!ValidQualificationParameters(window) &&
          !ValidQualificationParameters(anchor),
          "participation and anchor bounds remain enforced");

    auto winners = rolling;
    winners.winnerCount = 1025;
    check(!ValidQualificationParameters(winners),
          "recipient ceiling remains enforced");

    int64_t cutoff = -1;
    check(QualificationCutoff(fixed, 10, cutoff) && cutoff == 3 &&
          QualificationCutoff(rolling, 10, cutoff) && cutoff == 9,
          "fixed and rolling cutoffs resolve from the supplied parent");

    cutoff = 777;
    auto deep = rolling;
    deep.freezeDepth = 4;
    check(!QualificationCutoff(deep, 2, cutoff) && cutoff == 777 &&
          !QualificationCutoff(disabled, 10, cutoff) && cutoff == 777 &&
          !QualificationCutoff(rolling,
              std::numeric_limits<int64_t>::max(), cutoff) && cutoff == 777,
          "failed cutoff resolution preserves output at height boundaries");

    auto branch = rolling;
    branch.evidenceWindow = 720;
    branch.issuerPublicKey.push_back(2);
    check(rolling.evidenceWindow == 360 &&
          rolling.issuerPublicKey.empty() &&
          branch.evidenceWindow == 720,
          "independent profile copies do not share mutable settings");

    std::cout << "CHECKS: " << checks << "\nFAILURES: " << failures << '\n';
    return checks == 12 && failures == 0 ? 0 : 1;
}
