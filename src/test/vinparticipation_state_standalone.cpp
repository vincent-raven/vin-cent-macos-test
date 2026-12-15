#include "vinparticipationstate.h"
#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"
#include <iostream>
#include <vector>
#include <string>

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

        const auto genesis = uint256S("01");
        const auto b1 = uint256S("11");
        const auto b2 = uint256S("12");
        const auto b3 = uint256S("13");
        const auto b4 = uint256S("14");
        const auto fork2 = uint256S("22");

        vinpulse::Pulse p;
        p.genesis = genesis;
        p.accountId = 100;
        p.nodeId = Hash160(GetScriptForDestination(
            CKeyID(node.GetPubKey().GetID())));
        p.enabled = true;
        p.startHeight = 1;
        p.endHeight = 50;
        p.sequence = 1;
        check(issuer.SignCompact(vinpulse::Digest(p), p.signature),
              "signed registration fixture");

        Evidence e;
        e.genesis = genesis;
        e.accountId = p.accountId;
        e.nodeId = p.nodeId;
        e.authorizationSequence = p.sequence;
        e.authorizationDigest = vinpulse::Digest(p);
        e.anchorHeight = 1;
        e.anchorHash = b1;
        check(Sign(e, node), "signed evidence fixture");

        auto empty = [&](const ReplayState& state) {
            std::vector<Entry> entries;
            return state.Eligible(entries) && entries.empty();
        };
        auto one = [&](const ReplayState& state) {
            std::vector<Entry> entries;
            return state.Eligible(entries) && entries.size() == 1 &&
                   entries[0].accountId == p.accountId &&
                   entries[0].nodeId == p.nodeId &&
                   entries[0].authorizationDigest == vinpulse::Digest(p);
        };

        ReplayState state(genesis, issuer.GetPubKey(), 2, 10);
        check(empty(state), "genesis has no eligible entries");

        Evidence sameBlock = e;
        sameBlock.anchorHeight = 0;
        sameBlock.anchorHash = genesis;
        check(Sign(sameBlock, node), "same-block test evidence signed");
        check(!state.Append(1, b1, genesis, {p}, {sameBlock}) &&
              state.Height() == 0 && state.TipHash() == genesis &&
              empty(state), "same-block registration cannot admit evidence");

        check(state.Append(1, b1, genesis, {p}, {}) && empty(state),
              "registration alone gives no activity");
        const ReplayState atOne = state;

        check(!state.Append(3, b3, b1, {}, {}) &&
              state.Height() == 1 && state.TipHash() == b1,
              "skipped height rejected without tip change");
        check(!state.Append(2, b2, genesis, {}, {}) &&
              state.Height() == 1 && state.TipHash() == b1,
              "wrong parent rejected without tip change");

        Evidence bad = e;
        bad.accountId = 999;
        check(Sign(bad, node), "unauthorized evidence fixture signed");
        check(!state.Append(2, b2, b1, {}, {e, bad}) &&
              state.Height() == 1 && empty(state),
              "failed evidence batch leaves no partial activity");

        auto invalidRegistration = p;
        invalidRegistration.sequence = 0;
        check(issuer.SignCompact(vinpulse::Digest(invalidRegistration),
                                 invalidRegistration.signature),
              "invalid registration fixture signed");
        check(!state.Append(2, b2, b1, {invalidRegistration}, {e}) &&
              state.Height() == 1 && empty(state),
              "failed QPID update leaves no partial activity");

        check(state.Append(2, b2, b1, {}, {e, e}) && one(state),
              "duplicate evidence yields one entry");
        const ReplayState atTwo = state;

        ReplayState replay(genesis, issuer.GetPubKey(), 2, 10);
        check(replay.Append(1, b1, genesis, {p}, {}) &&
              replay.Append(2, b2, b1, {}, {e, e}) &&
              one(replay) && replay.TipHash() == state.TipHash(),
              "independent replay derives the same entry");

        check(state.Append(3, b3, b2, {}, {}) && one(state),
              "evidence survives at window lower boundary");
        check(state.Append(4, b4, b3, {}, {}) && empty(state),
              "evidence expires outside window");
        check(one(atTwo), "saved parent snapshot remains independent");

        auto fork = atOne;
        check(fork.Append(2, fork2, b1, {}, {}) && empty(fork),
              "alternate branch has no orphan activity");

        Evidence branchEvidence = e;
        branchEvidence.anchorHeight = 2;
        branchEvidence.anchorHash = b2;
        check(Sign(branchEvidence, node), "orphan-anchor fixture signed");
        check(!fork.Append(3, uint256S("23"), fork2, {}, {branchEvidence}) &&
              fork.Height() == 2 && empty(fork),
              "orphan-branch anchor rejected atomically");

        branchEvidence.anchorHash = fork2;
        check(Sign(branchEvidence, node) &&
              fork.Append(3, uint256S("23"), fork2, {}, {branchEvidence}) &&
              one(fork), "evidence on alternate ancestry accepted");

        CKey nodeB, nodeC;
        secret.back() = 3;
        nodeB.Set(secret.begin(), secret.end(), true);
        secret.back() = 4;
        nodeC.Set(secret.begin(), secret.end(), true);

        auto credentialFor = [&](const CKey& key, uint64_t account) {
            auto credential = p;
            credential.accountId = account;
            credential.nodeId = Hash160(GetScriptForDestination(
                CKeyID(key.GetPubKey().GetID())));
            check(issuer.SignCompact(vinpulse::Digest(credential),
                                     credential.signature),
                  "additional node credential signed");
            return credential;
        };
        const auto pB = credentialFor(nodeB, 100);
        const auto pC = credentialFor(nodeC, 200);

        auto evidenceFor = [&](const vinpulse::Pulse& credential,
                               const CKey& key) {
            Evidence item = e;
            item.accountId = credential.accountId;
            item.nodeId = credential.nodeId;
            item.authorizationSequence = credential.sequence;
            item.authorizationDigest = vinpulse::Digest(credential);
            check(Sign(item, key), "additional node evidence signed");
            return item;
        };
        const auto eB = evidenceFor(pB, nodeB);
        const auto eC = evidenceFor(pC, nodeC);

        ReplayState multi(genesis, issuer.GetPubKey(), 5, 10);
        check(multi.Append(1, b1, genesis, {pC, pB, p}, {}) &&
              multi.Append(2, b2, b1, {}, {eC, eB, e, e}),
              "multiple accounts and nodes admitted");

        std::vector<Entry> many;
        check(multi.Eligible(many) && many.size() == 3 &&
              many[0].accountId == 100 && many[1].accountId == 100 &&
              many[2].accountId == 200 &&
              many[0].nodeId < many[1].nodeId &&
              ((many[0].nodeId == p.nodeId &&
                many[1].nodeId == pB.nodeId) ||
               (many[0].nodeId == pB.nodeId &&
                many[1].nodeId == p.nodeId)) &&
              many[2].nodeId == pC.nodeId,
              "canonical account/node order with duplicates collapsed");

        auto replacement = p;
        replacement.sequence = 2;
        check(issuer.SignCompact(vinpulse::Digest(replacement),
                                 replacement.signature) &&
              multi.Append(3, b3, b2, {replacement}, {}),
              "credential replacement replayed");
        check(multi.Eligible(many) && many.size() == 2 &&
              many[0].accountId == 100 && many[0].nodeId == pB.nodeId &&
              many[1].accountId == 200 && many[1].nodeId == pC.nodeId,
              "replacement removes only the old credential activity");

        Evidence renewed = e;
        renewed.authorizationSequence = replacement.sequence;
        renewed.authorizationDigest = vinpulse::Digest(replacement);
        renewed.anchorHeight = 3;
        renewed.anchorHash = b3;
        check(Sign(renewed, node) &&
              multi.Append(4, b4, b3, {}, {renewed}) &&
              multi.Eligible(many) && many.size() == 3,
              "fresh replacement evidence restores the node");

        replacement.sequence = 3;
        replacement.enabled = false;
        check(issuer.SignCompact(vinpulse::Digest(replacement),
                                 replacement.signature) &&
              multi.Append(5, uint256S("15"), b4, {replacement}, {}) &&
              multi.Eligible(many) && many.size() == 2 &&
              many[0].accountId == 100 && many[0].nodeId == pB.nodeId &&
              many[1].accountId == 200 && many[1].nodeId == pC.nodeId,
              "disabling one node preserves the account's other node");

        uint256 root;
        check(atTwo.Commitment(root) && !root.IsNull(),
              "reconstructed commitment produced");
        check(replay.MatchesCommitment(root),
              "independent replay agrees on commitment");
        check(!atTwo.MatchesCommitment(uint256S("ff")),
              "incorrect supplied commitment rejected");

        auto sameMembersBranch = atOne;
        check(sameMembersBranch.Append(
                  2, uint256S("24"), b1, {}, {e, e}) &&
              one(sameMembersBranch) &&
              !sameMembersBranch.MatchesCommitment(root),
              "cutoff block hash bound despite identical membership");

        auto later = replay;
        check(later.Append(3, b3, b2, {}, {}) && one(later) &&
              !later.MatchesCommitment(root),
              "selection and cutoff heights bound");

        ReplayState wider(genesis, issuer.GetPubKey(), 3, 10);
        check(wider.Append(1, b1, genesis, {p}, {}) &&
              wider.Append(2, b2, b1, {}, {e, e}) && one(wider) &&
              !wider.MatchesCommitment(root), "evidence window bound");

        ReplayState otherAge(genesis, issuer.GetPubKey(), 2, 9);
        check(otherAge.Append(1, b1, genesis, {p}, {}) &&
              otherAge.Append(2, b2, b1, {}, {e, e}) && one(otherAge) &&
              !otherAge.MatchesCommitment(root), "anchor age limit bound");

        ReplayState otherQpid(genesis, issuer.GetPubKey(), 2, 10);
        check(otherQpid.Append(1, b1, genesis, {p, pB}, {}) &&
              otherQpid.Append(2, b2, b1, {}, {e, e}) && one(otherQpid) &&
              !otherQpid.MatchesCommitment(root),
              "QPID state bound despite identical eligible membership");

        auto makeMulti = [&](const std::vector<vinpulse::Pulse>& regs,
                             const std::vector<Evidence>& proofs) {
            ReplayState result(genesis, issuer.GetPubKey(), 5, 10);
            check(result.Append(1, b1, genesis, regs, {}) &&
                  result.Append(2, b2, b1, {}, proofs),
                  "commitment membership fixture replayed");
            return result;
        };
        const auto full = makeMulti({pC, pB, p}, {eC, eB, e, e});
        const auto reordered = makeMulti({p, pB, pC}, {e, eB, eC});
        const auto missing = makeMulti({p, pB, pC}, {e, eB});
        uint256 fullRoot, missingRoot;
        check(full.Commitment(fullRoot) &&
              reordered.MatchesCommitment(fullRoot),
              "record order and duplicate evidence do not change root");
        check(missing.Commitment(missingRoot) &&
              !full.MatchesCommitment(missingRoot),
              "omitted-member commitment rejected");
        check(!missing.MatchesCommitment(fullRoot),
              "extra-member commitment rejected");

        check(!replay.Append(3, b3, b1, {}, {}) &&
              replay.MatchesCommitment(root),
              "failed append preserves commitment");

        ReplayState emptyA(genesis, issuer.GetPubKey(), 2, 10);
        ReplayState emptyB(uint256S("07"), issuer.GetPubKey(), 2, 10);
        uint256 emptyRoot;
        check(emptyA.Commitment(emptyRoot) &&
              !emptyB.MatchesCommitment(emptyRoot),
              "genesis bound for empty membership");

        ReplayState invalidCommitment(genesis, issuer.GetPubKey(), 0, 10);
        uint256 invalidRoot = root;
        check(!invalidCommitment.Commitment(invalidRoot) &&
              invalidRoot.IsNull() &&
              !invalidCommitment.MatchesCommitment(root),
              "invalid state rejects commitment and clears output");

        const uint256 selectionSeed = uint256S("abcd");
        std::vector<vinselection::Blocksmith> selected;
        check(full.SelectBlocksmiths(selectionSeed, 10, selected) &&
              selected.size() == 2 &&
              selected[0].accountId == 100 &&
              selected[1].accountId == 200 &&
              (selected[0].nodeId == p.nodeId ||
               selected[0].nodeId == pB.nodeId) &&
              selected[1].nodeId == pC.nodeId,
              "three eligible nodes yield only two account selections");

        std::vector<vinselection::Blocksmith> independentlySelected;
        bool sameSelection =
            reordered.SelectBlocksmiths(
                selectionSeed, 10, independentlySelected) &&
            independentlySelected.size() == selected.size();
        if (sameSelection) {
            for (size_t i = 0; i < selected.size(); ++i)
                sameSelection = sameSelection &&
                    selected[i].accountId == independentlySelected[i].accountId &&
                    selected[i].nodeId == independentlySelected[i].nodeId;
        }
        check(sameSelection, "independent replay selects identical Blocksmiths");

        const auto fewerNodes = makeMulti({p, pB, pC}, {e, eC});
        // VIN_ACCOUNT_ONLY_SELECTION_REGRESSION_V1
        std::vector<uint64_t> accountOnlyWinners;
        check(full.SelectBlocksmithAccounts(
                  selectionSeed, 10, accountOnlyWinners) &&
              accountOnlyWinners == std::vector<uint64_t>({100, 200}),
              "multiple nodes produce one entry per account");

        check(emptyA.SelectBlocksmithAccounts(
                  selectionSeed, 1, accountOnlyWinners) &&
              accountOnlyWinners.empty(),
              "zero qualifying nodes yield no account selection");

        accountOnlyWinners = {999};
        check(!full.SelectBlocksmithAccounts(
                  selectionSeed, 0, accountOnlyWinners) &&
              accountOnlyWinners.empty(),
              "invalid account-only winner count fails closed");

        accountOnlyWinners = {999};
        check(!invalidCommitment.SelectBlocksmithAccounts(
                  selectionSeed, 1, accountOnlyWinners) &&
              accountOnlyWinners.empty(),
              "invalid account-only state fails closed");

        // VIN_ACCOUNT_PRODUCER_MEMBERSHIP_REGRESSION_V1
        check(full.IsSelectedAccountNode(
                  selectionSeed, 10, 100, p.nodeId) &&
              full.IsSelectedAccountNode(
                  selectionSeed, 10, 100, pB.nodeId) &&
              full.IsSelectedAccountNode(
                  selectionSeed, 10, 200, pC.nodeId),
              "multiple authorized nodes can represent winning accounts");

        check(!full.IsSelectedAccountNode(
                  selectionSeed, 10, 100, pC.nodeId) &&
              !full.IsSelectedAccountNode(
                  selectionSeed, 10, 200, p.nodeId),
              "node cannot represent a different account");

        check(!full.IsSelectedAccountNode(
                  selectionSeed, 10, 999, p.nodeId) &&
              !full.IsSelectedAccountNode(
                  selectionSeed, 10, 0, p.nodeId) &&
              !full.IsSelectedAccountNode(
                  selectionSeed, 10, 100, uint160()),
              "unknown account and empty node rejected");

        check(!emptyA.IsSelectedAccountNode(
                  selectionSeed, 1, 100, p.nodeId) &&
              !invalidCommitment.IsSelectedAccountNode(
                  selectionSeed, 1, 100, p.nodeId) &&
              !full.IsSelectedAccountNode(
                  selectionSeed, 0, 100, p.nodeId),
              "empty and invalid selection states reject producers");

        std::vector<uint64_t> soleWinner;
        bool onlyWinnerValid = true;
        for (unsigned i = 1; i <= 64; ++i) {
            const uint256 seed = uint256S(std::to_string(i));
            if (!full.SelectBlocksmithAccounts(
                    seed, 1, soleWinner) ||
                soleWinner.size() != 1) {
                onlyWinnerValid = false;
                break;
            }
            const bool aWins = soleWinner[0] == 100;
            onlyWinnerValid = onlyWinnerValid &&
                full.IsSelectedAccountNode(
                    seed, 1, aWins ? 100 : 200,
                    aWins ? p.nodeId : pC.nodeId) &&
                !full.IsSelectedAccountNode(
                    seed, 1, aWins ? 200 : 100,
                    aWins ? pC.nodeId : p.nodeId);
        }
        check(onlyWinnerValid,
              "only the drawn account can authorize a producer");

        bool accountOnlyInvariant = true;
        for (unsigned accountSeed = 1; accountSeed <= 64; ++accountSeed) {
            const uint256 seed =
                uint256S(std::to_string(accountSeed));
            std::vector<uint64_t> withExtra, withoutExtra;
            const auto expectedWinner =
                vinselection::SelectAccounts({100, 200}, seed, 1);

            accountOnlyInvariant =
                accountOnlyInvariant &&
                full.SelectBlocksmithAccounts(seed, 1, withExtra) &&
                fewerNodes.SelectBlocksmithAccounts(
                    seed, 1, withoutExtra) &&
                withExtra == withoutExtra &&
                withExtra == expectedWinner &&
                withExtra.size() == 1;
        }
        check(accountOnlyInvariant,
              "extra nodes never multiply account-only draw chances");

        bool accountInvariant = true;
        bool assignmentValid = true;
        for (unsigned i = 1; i <= 64; ++i) {
            const uint256 seed = uint256S(std::to_string(i));
            std::vector<vinselection::Blocksmith> a, b;
            const auto expectedAccounts =
                vinselection::SelectAccounts({100, 200}, seed, 1);
            const bool ok = full.SelectBlocksmiths(seed, 1, a) &&
                fewerNodes.SelectBlocksmiths(seed, 1, b) &&
                a.size() == 1 && b.size() == 1 &&
                expectedAccounts.size() == 1;
            if (!ok) {
                accountInvariant = false;
                assignmentValid = false;
                continue;
            }
            accountInvariant = accountInvariant &&
                a[0].accountId == b[0].accountId &&
                a[0].accountId == expectedAccounts[0];
            const std::vector<uint160> nodes = a[0].accountId == 100
                ? std::vector<uint160>{p.nodeId, pB.nodeId}
                : std::vector<uint160>{pC.nodeId};
            uint160 expectedNode;
            assignmentValid = assignmentValid &&
                vinselection::AssignBlocksmithNode(
                    a[0].accountId, nodes, seed, expectedNode) &&
                a[0].nodeId == expectedNode;
        }
        check(accountInvariant,
              "extra node never changes account choice for identical seeds");
        check(assignmentValid,
              "selected account assigned only its deterministic eligible node");

        check(multi.SelectBlocksmiths(selectionSeed, 10, selected) &&
              selected.size() == 2 &&
              selected[0].accountId == 100 &&
              selected[0].nodeId == pB.nodeId &&
              selected[1].accountId == 200 &&
              selected[1].nodeId == pC.nodeId,
              "disabled node excluded from Blocksmith assignment");

        selected = {{100, p.nodeId}};
        check(emptyA.SelectBlocksmiths(selectionSeed, 1, selected) &&
              selected.empty(), "empty eligibility introduces no fallback");
        selected = {{100, p.nodeId}};
        check(!full.SelectBlocksmiths(selectionSeed, 0, selected) &&
              selected.empty(), "invalid winner count clears selection");
        selected = {{100, p.nodeId}};
        check(!invalidCommitment.SelectBlocksmiths(
                  selectionSeed, 1, selected) && selected.empty(),
              "invalid replay state clears selection");

        ReplayState invalid(genesis, issuer.GetPubKey(), 0, 10);
        std::vector<Entry> entries;
        check(!invalid.Append(1, b1, genesis, {}, {}) &&
              !invalid.Eligible(entries), "invalid window fails closed");
    }
    ECC_Stop();
    std::cout << "FAILURES: " << failures << '\n';
    return failures ? 1 : 0;
}
