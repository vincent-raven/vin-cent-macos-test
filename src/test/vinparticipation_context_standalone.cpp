#include "vinparticipationcontext.h"
#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"

#include <iostream>
#include <vector>

int main()
{
    ECC_Start();
    int failures = 0;
    {
        ECCVerifyHandle verifyHandle;
        using namespace vinparticipation;
        auto check = [&](bool ok, const char* label) {
            std::cout << (ok ? "PASS: " : "FAIL: ") << label << '\n';
            if (!ok) ++failures;
        };

        std::vector<unsigned char> secret(32, 0);
        secret.back() = 1;
        CKey node;
        node.Set(secret.begin(), secret.end(), true);
        secret.back() = 2;
        CKey issuer;
        issuer.Set(secret.begin(), secret.end(), true);

        const uint256 genesis = uint256S("01");
        const uint256 anchor = uint256S("03");
        vinpulse::Pulse credential;
        credential.genesis = genesis;
        credential.accountId = 100;
        credential.nodeId = Hash160(GetScriptForDestination(
            CKeyID(node.GetPubKey().GetID())));
        credential.enabled = true;
        credential.startHeight = 1;
        credential.endHeight = 200;
        credential.sequence = 7;

        auto stateFor = [&](vinpulse::Pulse p, const char* label) {
            vinqpid::State state;
            check(issuer.SignCompact(vinpulse::Digest(p), p.signature) &&
                  state.Apply({p}, genesis, issuer.GetPubKey()), label);
            return state;
        };
        const auto parent = stateFor(credential, "authenticated QPID fixture");

        Evidence good;
        good.genesis = genesis;
        good.accountId = credential.accountId;
        good.nodeId = credential.nodeId;
        good.authorizationSequence = credential.sequence;
        good.authorizationDigest = vinpulse::Digest(credential);
        good.anchorHeight = 100;
        good.anchorHash = anchor;
        check(Sign(good, node), "signed evidence fixture");

        auto accepts = [&](const Evidence& e, const vinqpid::State& state,
                           int64_t height = 101, int64_t age = 10) {
            return VerifyAdmission(e, genesis, anchor, height, age, state);
        };
        check(accepts(good, parent), "valid admission");
        check(accepts(good, parent, 110), "anchor age inclusive boundary");
        check(!accepts(good, parent, 111), "anchor too old");
        check(!accepts(good, parent, 100), "same-block anchor rejected");
        check(!accepts(good, parent, 99), "future anchor rejected");
        check(!accepts(good, parent, 0), "invalid inclusion height");
        check(!accepts(good, parent, 101, 0), "invalid anchor age limit");

        check(!VerifyAdmission(good, genesis, uint256S("04"),
                               101, 10, parent), "wrong-branch anchor");
        check(!VerifyAdmission(good, genesis, uint256(),
                               101, 10, parent), "missing ancestor hash");
        check(!VerifyAdmission(good, uint256S("05"), anchor,
                               101, 10, parent), "wrong chain");
        check(!accepts(good, vinqpid::State()), "missing authorization");

        auto rejectSigned = [&](const char* label, auto change) {
            Evidence bad = good;
            change(bad);
            check(Sign(bad, node) && !accepts(bad, parent), label);
        };
        rejectSigned("signed wrong account", [](Evidence& e) {
            ++e.accountId; });
        rejectSigned("signed wrong authorization sequence", [](Evidence& e) {
            ++e.authorizationSequence; });
        rejectSigned("signed wrong authorization digest", [](Evidence& e) {
            e.authorizationDigest = uint256S("06"); });

        Evidence badSignature = good;
        badSignature.signature.clear();
        check(!accepts(badSignature, parent), "unsigned evidence rejected");

        Evidence endBoundary = good;
        endBoundary.anchorHeight = 198;
        check(Sign(endBoundary, node), "expiry boundary evidence signed");
        check(accepts(endBoundary, parent, 199),
              "authorization valid immediately before end");
        check(!accepts(endBoundary, parent, 200),
              "matching authorization expires exactly at end");

        auto startsLater = credential;
        startsLater.startHeight = 102;
        const auto laterState = stateFor(
            startsLater, "start boundary credential fixture");
        Evidence startBoundary = good;
        startBoundary.authorizationDigest = vinpulse::Digest(startsLater);
        check(Sign(startBoundary, node), "start boundary evidence signed");
        check(!accepts(startBoundary, laterState, 101),
              "matching authorization rejected before start");
        check(accepts(startBoundary, laterState, 102),
              "matching authorization valid exactly at start");

        auto changed = credential;
        changed.endHeight = 101;
        const auto expired = stateFor(changed, "expired credential fixture");
        check(!accepts(good, expired), "expired authorization rejected");

        changed = credential;
        changed.startHeight = 102;
        const auto future = stateFor(changed, "future credential fixture");
        check(!accepts(good, future), "not-yet-valid authorization rejected");

        changed = credential;
        changed.sequence = 8;
        changed.enabled = false;
        auto disabled = parent;
        check(issuer.SignCompact(vinpulse::Digest(changed), changed.signature) &&
              disabled.Apply({changed}, genesis, issuer.GetPubKey()),
              "authenticated disabling update");
        check(!accepts(good, disabled), "disabled authorization rejected");

        changed.enabled = true;
        auto replaced = parent;
        check(issuer.SignCompact(vinpulse::Digest(changed), changed.signature) &&
              replaced.Apply({changed}, genesis, issuer.GetPubKey()),
              "authenticated replacement update");
        check(!accepts(good, replaced), "old evidence after replacement");

        Evidence fresh = good;
        fresh.authorizationSequence = changed.sequence;
        fresh.authorizationDigest = vinpulse::Digest(changed);
        check(Sign(fresh, node) && accepts(fresh, replaced),
              "fresh evidence for replacement credential");
        check(accepts(good, parent),
              "original parent snapshot remains independent");
    }
    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
