#include <functional>
#include "vinblocksmithhandoffvalidator.h"
#include "vinproducerproof.h"
#include "vinproducerwire.h"
#include "vinreplayedhistoricalbeacon.h"
#include "vinpulse.h"
#include "vinparticipationwire.h"
#include "vinhistoricalbeacon.h"
#include "vinhistoricalauthority.h"
#include "vinbeaconverify.h"
#include "hash.h"
#include "vinbeaconhandoff.h"
#include "blst.h"
#include "vinbeaconhandoffwire.h"
#include "vinbeaconhandoffapproval.h"
#include "vinbeaconrecord.h"
#include "vinbeaconhistory.h"
#include "random.h"
#include "key.h"

// VIN_HISTORICAL_RECORD_RECONSTRUCTION_TEST_V1
// Synthetic historical blocks, non-enforcing.

#include "vinrecordhistory.h"
#include "vinrecordfragments.h"

#include "chain.h"
#include "crypto/sha256.h"
#include "consensus/merkle.h"
#include "primitives/block.h"

#include <algorithm>
#include <iostream>
#include <memory>
#include <vector>


// VIN_HISTORICAL_VINH_DUAL_APPROVAL_REGRESSION_V1
// Non-enforcing: synthetic ancestry and bootstrap trust.

static CKey TestKey(unsigned char n)
{
    std::vector<unsigned char> bytes(32, 0);
    bytes.back() = n;
    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);
    return key;
}

static blst_scalar TestScalar(uint64_t n)
{
    uint64_t words[4] = {n, 0, 0, 0};
    blst_fr field;
    blst_fr_from_uint64(&field, words);
    blst_scalar result;
    blst_scalar_from_fr(&result, &field);
    return result;
}

static std::vector<unsigned char> TestBlsKey(
    const blst_scalar& scalar)
{
    blst_p1 point;
    blst_sk_to_pk_in_g1(&point, &scalar);
    std::vector<unsigned char> encoded(48);
    blst_p1_compress(encoded.data(), &point);
    return encoded;
}

static std::vector<unsigned char> TestHandoffSignature(
    const vinbeacon::HandoffRecord& record,
    const blst_scalar& scalar)
{
    const uint256 message =
        vinbeacon::CommitteeHandoffMessage(record);

    static const unsigned char dst[] =
        "VIN_CENT_COMMITTEE_HANDOFF_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    blst_p2 hashPoint;
    blst_hash_to_g2(
        &hashPoint, message.begin(), 32,
        dst, sizeof(dst)-1, nullptr, 0);

    blst_p2 signature;
    blst_sign_pk_in_g1(&signature, &hashPoint, &scalar);

    std::vector<unsigned char> encoded(96);
    blst_p2_compress(encoded.data(), &signature);
    return encoded;
}

static int checks = 0;
static int failures = 0;

static void check(bool ok, const char* label)
{
    ++checks;
    if (!ok) ++failures;

    std::cout << (ok ? "PASS: " : "FAIL: ")
              << label << '\n';
}

static std::vector<unsigned char> Data(size_t n)
{
    std::vector<unsigned char> out(n);

    for (size_t i = 0; i < n; ++i)
        out[i] = static_cast<unsigned char>(i & 255);

    return out;
}

static vinfragments::RecordDigest Hash(
    const std::vector<unsigned char>& data)
{
    vinfragments::RecordDigest digest{};

    CSHA256()
        .Write(data.data(), data.size())
        .Finalize(digest.data());

    return digest;
}

static CBlock MakeBlock(
    const uint256& parent,
    int height,
    const std::vector<CScript>& scripts)
{
    CBlock block;

    block.nVersion = 4;
    block.hashPrevBlock = parent;
    block.nTime = 1700000000 + height;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce64 = height;
    block.mix_hash = uint256S("55");

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig =
        CScript() << height << OP_0;
    coinbase.vout.emplace_back(
        5000000000, CScript() << OP_TRUE);

    block.vtx.push_back(
        MakeTransactionRef(std::move(coinbase)));

    for (const auto& script : scripts) {
        CMutableTransaction tx;
        tx.vout.emplace_back(0, script);
        block.vtx.push_back(
            MakeTransactionRef(std::move(tx)));
    }

    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

struct History {
    std::vector<CBlock> blocks;
    std::vector<uint256> hashes;
    std::vector<std::unique_ptr<CBlockIndex>> indexes;

    History(
        const uint256& genesis,
        const std::vector<std::vector<CScript>>& scripts)
    {
        const int tip = static_cast<int>(scripts.size()) - 1;

        blocks.resize(tip + 1);
        hashes.resize(tip + 1);
        hashes[0] = genesis;

        for (int h = 1; h <= tip; ++h) {
            blocks[h] = MakeBlock(
                hashes[h-1], h, scripts[h]);

            hashes[h] = blocks[h].GetHash();
        }

        for (int h = 0; h <= tip; ++h) {
            indexes.emplace_back(new CBlockIndex());

            auto* index = indexes.back().get();
            index->nHeight = h;
            index->phashBlock = &hashes[h];
            index->pprev =
                h ? indexes[h-1].get() : nullptr;
            index->BuildSkip();
        }
    }

    const CBlockIndex* Parent() const
    {
        return indexes.back().get();
    }

    vinparticipation::BlockReader Reader() const
    {
        return [this](
            const CBlockIndex& index,
            CBlock& output)
        {
            int h = index.nHeight;

            if (h < 1 ||
                static_cast<size_t>(h) >= blocks.size() ||
                index.GetBlockHash() != hashes[h])
                return false;

            output = blocks[h];
            return true;
        };
    }
};

int main()
{
    RandomInit();
    ECC_Start();
    {
    ECCVerifyHandle handle;
    const uint256 genesis = uint256S("01");

    const CKey issuer = TestKey(7);
    const CKey attacker = TestKey(8);

    const blst_scalar outgoingSecret = TestScalar(17);

    const auto outgoingKey = TestBlsKey(outgoingSecret);
    const auto incomingKey = TestBlsKey(TestScalar(19));

    vinbeacon::HandoffCertificate certificate;

    certificate.record.genesis = genesis;
    certificate.record.activationHeight = 8;
    certificate.record.sequence = 1;
    certificate.record.outgoingKey = outgoingKey;
    certificate.record.incomingKey = incomingKey;

    const bool issuerSigned =
        vinbeacon::SignHandoffRecord(
            certificate.record, issuer);

    certificate.committeeSignature =
        TestHandoffSignature(
            certificate.record, outgoingSecret);

    std::vector<unsigned char> original;

    const bool certificateEncoded =
        issuerSigned &&
        vinbeacon::EncodeHandoffCertificate(
            certificate, original);

    check(certificateEncoded && original.size() == 310,
          "real dual-signed VINH certificate encoded");

    const auto digest = Hash(original);


    std::vector<CScript> fragments;

    check(vinfragments::MakeFragments(
              original, fragments) &&
          fragments.size() == 8,
          "eight canonical certificate fragments");

    std::vector<std::vector<CScript>> scripts(8);

    if (fragments.size() == 8) {
        scripts[2] = {
            fragments[0], fragments[1], fragments[2]
        };
        scripts[3] = {
            fragments[3], fragments[4], fragments[5]
        };
        scripts[4] = {
            fragments[6], fragments[7]
        };
    }


    // VINK authorization is sourced from synthetic history.
    // Bootstrap inputs are independently trusted.
    // This fixture does not establish standard VINK relay.

    vinbeacon::CommitteeEpoch bootstrap;
    bootstrap.genesis = genesis;
    bootstrap.sourceHeight = 0;
    bootstrap.sourceHash = genesis;
    bootstrap.activationHeight = 1;
    bootstrap.retirementHeight = 2;
    bootstrap.publicKey = TestBlsKey(TestScalar(23));

    vinbeacon::CommitteeRecord rotation;
    rotation.genesis = genesis;
    rotation.activationHeight = 2;
    rotation.retirementHeight = 12;
    rotation.sequence = 1;
    rotation.publicKey = outgoingKey;

    CScript rotationScript;

    const bool rotationReady =
        vinbeacon::SignCommitteeRecord(rotation, issuer) &&
        vinbeacon::MakeCommitteeRecordScript(
            rotation, rotationScript);

    check(rotationReady,
          "signed VINK committee rotation created");

    if (rotationReady)
        scripts[1].push_back(rotationScript);

    History valid(genesis, scripts);
    std::vector<unsigned char> output;

    auto read = [&](
        const History& h,
        const vinparticipation::BlockReader& reader,
        int first, int last, size_t budget,
        const vinfragments::RecordDigest& id,
        const uint256& trustedGenesis)
    {
        return vinfragments::ReadHistoricalRecord(
            h.Parent(), trustedGenesis, reader,
            first, last, budget, id, output);
    };

    check(read(valid, valid.Reader(),
               2, 4, 3, digest, genesis) &&
          output == original,
          "record reconstructed from three historical blocks");

    check(!read(valid, valid.Reader(),
                2, 3, 2, digest, genesis),
          "incomplete record before deadline rejected");

    check(!read(valid, valid.Reader(),
                2, 4, 2, digest, genesis),
          "insufficient replay budget rejected");

    auto missing = scripts;
    missing[4].pop_back();

    History absent(genesis, missing);

    check(!read(absent, absent.Reader(),
                2, 4, 3, digest, genesis),
          "missing historical fragment rejected");

    auto duplicate = scripts;
    duplicate[4].push_back(fragments[0]);

    History repeated(genesis, duplicate);

    check(!read(repeated, repeated.Reader(),
                2, 4, 3, digest, genesis),
          "duplicate historical fragment rejected");

    auto damaged = scripts;
    damaged[2][0].back() ^= 1;

    History corrupted(genesis, damaged);

    check(!read(corrupted, corrupted.Reader(),
                2, 4, 3, digest, genesis),
          "altered historical fragment rejected");

    const auto unavailable =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (index.nHeight == 3)
                return false;

            return valid.Reader()(index, block);
        };

    check(!read(valid, unavailable,
                2, 4, 3, digest, genesis),
          "missing historical block rejected");

    const auto tampered =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (!valid.Reader()(index, block))
                return false;

            if (index.nHeight == 3)
                ++block.nTime;

            return true;
        };

    check(!read(valid, tampered,
                2, 4, 3, digest, genesis),
          "altered historical header rejected");

    check(!read(valid, valid.Reader(),
                2, 4, 3, digest, uint256S("999")),
          "wrong trusted genesis rejected");

    auto wrongDigest = digest;
    wrongDigest[0] ^= 1;

    check(!read(valid, valid.Reader(),
                2, 4, 3, wrongDigest, genesis),
          "wrong record digest rejected");

    auto malformed = scripts;
    malformed[2][0] << OP_TRUE;

    History malformedHistory(genesis, malformed);

    check(!read(malformedHistory, malformedHistory.Reader(),
                2, 4, 3, digest, genesis),
          "malformed recognized fragment rejected");

    auto reordered = scripts;
    std::reverse(
        reordered[3].begin(),
        reordered[3].end());

    History differentOrder(genesis, reordered);

    check(read(differentOrder, differentOrder.Reader(),
               2, 4, 3, digest, genesis) &&
          output == original,
          "fragment transaction order does not matter");

    output = original;

    check(!read(valid, valid.Reader(),
                2, 3, 2, digest, genesis) &&
          output.empty(),
          "failed replay clears output");


    std::vector<vinbeacon::CommitteeEpoch> epochs;

    const bool committeeReplayed =
        vinbeacon::ReconstructSignedCommitteeHistory(
            valid.Parent(), genesis, bootstrap,
            issuer.GetPubKey(), valid.Reader(),
            7, epochs);

    check(committeeReplayed && epochs.size() == 2,
          "historical signed VINK schedule reconstructed");

    std::vector<unsigned char> resolvedKey;

    check(committeeReplayed &&
          vinbeacon::ResolveAuthenticatedCommitteeKey(
              valid.Parent(), genesis,
              epochs, resolvedKey) &&
          resolvedKey == outgoingKey,
          "outgoing key resolved from signed chain history");

    const bool recovered =
        read(valid, valid.Reader(),
             2, 4, 3, digest, genesis);

    vinbeacon::HandoffCertificate decoded;

    const bool decodedOK =
        recovered &&
        vinbeacon::DecodeHandoffCertificate(
            output, decoded);

    check(decodedOK &&
          output == original &&
          decoded.record.incomingKey == incomingKey,
          "complete VINH reconstructed and decoded");

    auto approve = [&](
        const vinbeacon::HandoffCertificate& cert,
        const CPubKey& authority,
        const std::vector<unsigned char>& key)
    {
        return vinbeacon::VerifyDualApprovedHandoff(
            cert.record, genesis, 8,
            key, authority, cert.committeeSignature);
    };

    check(decodedOK &&
          approve(decoded, issuer.GetPubKey(), resolvedKey),
          "historical VINH accepted with both signatures");

    check(decodedOK &&
          !approve(decoded, attacker.GetPubKey(), resolvedKey),
          "unauthorized bootstrap issuer rejected");

    check(decodedOK &&
          !approve(decoded, issuer.GetPubKey(), incomingKey),
          "incorrect historical committee key rejected");

    auto corruptedApproval = decoded;

    if (!corruptedApproval.committeeSignature.empty())
        corruptedApproval.committeeSignature[20] ^= 1;

    check(decodedOK &&
          !approve(corruptedApproval,
                   issuer.GetPubKey(), resolvedKey),
          "altered historical committee approval rejected");

    auto substituted = decoded;

    if (!substituted.record.incomingKey.empty())
        substituted.record.incomingKey[0] ^= 1;

    check(decodedOK &&
          !approve(substituted,
                   issuer.GetPubKey(), resolvedKey),
          "substituted successor committee rejected");

    check(!read(valid, valid.Reader(),
                2, 3, 2, digest, genesis),
          "incomplete VINH before deadline rejected");

    check(!read(valid, tampered,
                2, 4, 3, digest, genesis),
          "modified VINH source block rejected");

    check(decodedOK &&
          decoded.record.activationHeight == 8 &&
          epochs.size() == 2 &&
          epochs[1].activationHeight == 2 &&
          epochs[1].retirementHeight == 12,
          "handoff lies within outgoing committee epoch");


    // VIN_HISTORICAL_AUTHORITY_HANDOFF_REGRESSION_V1
    // Synthetic accepted ancestry and immutable trusted policy.
    // Authentication is derived here; AuthorityMachine does not verify it.
    auto authenticateHistoricalHandoff = [&](
        const History& history,
        int lastFragmentHeight,
        const CPubKey& trustedIssuer)
    {
        std::vector<vinbeacon::CommitteeEpoch> verifiedEpochs;
        std::vector<unsigned char> historicalKey;
        std::vector<unsigned char> certificateBytes;
        vinbeacon::HandoffCertificate historicalCertificate;

        if (!vinbeacon::ReconstructSignedCommitteeHistory(
                history.Parent(), genesis, bootstrap,
                trustedIssuer, history.Reader(), 7, verifiedEpochs) ||
            !vinbeacon::ResolveAuthenticatedCommitteeKey(
                history.Parent(), genesis,
                verifiedEpochs, historicalKey) ||
            !vinfragments::ReadHistoricalRecord(
                history.Parent(), genesis, history.Reader(),
                2, lastFragmentHeight,
                static_cast<size_t>(lastFragmentHeight - 1),
                digest, certificateBytes) ||
            !vinbeacon::DecodeHandoffCertificate(
                certificateBytes, historicalCertificate))
            return false;

        return vinbeacon::VerifyDualApprovedHandoff(
            historicalCertificate.record, genesis, 8,
            historicalKey, trustedIssuer,
            historicalCertificate.committeeSignature);
    };

    const vinbeacon::HandoffPolicy handoffPolicy{1, 8};

    auto replayBootstrapHeights = [](
        vinbeacon::AuthorityMachine& authority)
    {
        for (int height = 1; height < 8; ++height) {
            if (!authority.Apply(height, false))
                return false;
        }
        return authority.LastHeight() == 7 &&
               authority.Phase() == vinbeacon::AuthorityPhase::Bootstrap &&
               authority.BootstrapMayAuthorize() &&
               !authority.CommitteeMayAuthorize();
    };

    const bool authenticatedHistoricalHandoff =
        authenticateHistoricalHandoff(valid, 4, issuer.GetPubKey());

    check(authenticatedHistoricalHandoff,
          "accepted historical VINH yields authenticated handoff");

    vinbeacon::AuthorityMachine historicalHandoffMachine(handoffPolicy);

    check(replayBootstrapHeights(historicalHandoffMachine),
          "bootstrap authority valid before scheduled handoff");

    check(authenticatedHistoricalHandoff &&
          historicalHandoffMachine.Apply(8, authenticatedHistoricalHandoff) &&
          historicalHandoffMachine.LastHeight() == 8 &&
          historicalHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Decentralized &&
          historicalHandoffMachine.CommitteeMayAuthorize(),
          "historical dual approval activates handoff at height eight");

    check(!historicalHandoffMachine.BootstrapMayAuthorize(),
          "bootstrap issuer has no authority after handoff");

    vinbeacon::AuthorityMachine missingHandoffMachine(handoffPolicy);

    check(replayBootstrapHeights(missingHandoffMachine) &&
          !missingHandoffMachine.Apply(8, false) &&
          missingHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !missingHandoffMachine.BootstrapMayAuthorize() &&
          !missingHandoffMachine.CommitteeMayAuthorize(),
          "missing handoff halts at activation height");

    check(!missingHandoffMachine.Apply(9, authenticatedHistoricalHandoff) &&
          missingHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !missingHandoffMachine.BootstrapMayAuthorize() &&
          !missingHandoffMachine.CommitteeMayAuthorize(),
          "missing proof cannot restore bootstrap authority");

    const bool unauthorizedHistoricalHandoff =
        authenticateHistoricalHandoff(valid, 4, attacker.GetPubKey());

    vinbeacon::AuthorityMachine unauthorizedHandoffMachine(handoffPolicy);

    check(!unauthorizedHistoricalHandoff &&
          replayBootstrapHeights(unauthorizedHandoffMachine) &&
          !unauthorizedHandoffMachine.Apply(8, unauthorizedHistoricalHandoff) &&
          unauthorizedHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !unauthorizedHandoffMachine.BootstrapMayAuthorize() &&
          !unauthorizedHandoffMachine.CommitteeMayAuthorize(),
          "unauthorized bootstrap issuer cannot trigger transition");

    // A separately issuer-signed historical VINK names the wrong committee.
    // The VINH certificate still carries the original outgoing approval.
    auto incorrectCommitteeScripts = scripts;
    auto incorrectCommitteeRotation = rotation;
    incorrectCommitteeRotation.publicKey = incomingKey;
    CScript incorrectCommitteeScript;

    const bool incorrectCommitteeHistoryReady =
        vinbeacon::SignCommitteeRecord(incorrectCommitteeRotation, issuer) &&
        vinbeacon::MakeCommitteeRecordScript(
            incorrectCommitteeRotation, incorrectCommitteeScript);

    if (incorrectCommitteeHistoryReady)
        incorrectCommitteeScripts[1] = {incorrectCommitteeScript};

    History incorrectCommitteeHistory(genesis, incorrectCommitteeScripts);

    const bool incorrectCommitteeHandoff =
        authenticateHistoricalHandoff(
            incorrectCommitteeHistory, 4, issuer.GetPubKey());

    vinbeacon::AuthorityMachine incorrectCommitteeMachine(handoffPolicy);

    check(incorrectCommitteeHistoryReady &&
          !incorrectCommitteeHandoff &&
          replayBootstrapHeights(incorrectCommitteeMachine) &&
          !incorrectCommitteeMachine.Apply(8, incorrectCommitteeHandoff) &&
          incorrectCommitteeMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !incorrectCommitteeMachine.BootstrapMayAuthorize() &&
          !incorrectCommitteeMachine.CommitteeMayAuthorize(),
          "incorrect outgoing committee cannot trigger transition");

    const bool incompleteHistoricalHandoff =
        authenticateHistoricalHandoff(valid, 3, issuer.GetPubKey());

    vinbeacon::AuthorityMachine incompleteHandoffMachine(handoffPolicy);

    check(!incompleteHistoricalHandoff &&
          replayBootstrapHeights(incompleteHandoffMachine) &&
          !incompleteHandoffMachine.Apply(8, incompleteHistoricalHandoff) &&
          incompleteHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !incompleteHandoffMachine.BootstrapMayAuthorize() &&
          !incompleteHandoffMachine.CommitteeMayAuthorize(),
          "incomplete historical VINH fails closed");

    check(!historicalHandoffMachine.Apply(9, authenticatedHistoricalHandoff) &&
          historicalHandoffMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !historicalHandoffMachine.BootstrapMayAuthorize() &&
          !historicalHandoffMachine.CommitteeMayAuthorize(),
          "repeated handoff cannot restore bootstrap authority");


    // VIN_POST_HANDOFF_CONTINUITY_REGRESSION_V1
    // Phase continuity only; committee identity/rotation is separate.
    auto startDecentralizedAuthority = [&](
        vinbeacon::AuthorityMachine& authority)
    {
        const bool authenticated =
            authenticateHistoricalHandoff(valid, 4, issuer.GetPubKey());

        return authenticated &&
               replayBootstrapHeights(authority) &&
               authority.Apply(8, authenticated) &&
               authority.LastHeight() == 8 &&
               authority.Phase() ==
                   vinbeacon::AuthorityPhase::Decentralized &&
               authority.CommitteeMayAuthorize() &&
               !authority.BootstrapMayAuthorize();
    };

    auto continueAuthorityThroughTwelve = [&](
        vinbeacon::AuthorityMachine& authority)
    {
        if (!startDecentralizedAuthority(authority))
            return false;

        for (int height = 9; height <= 12; ++height) {
            if (!authority.Apply(height, false) ||
                authority.LastHeight() != height ||
                authority.Phase() !=
                    vinbeacon::AuthorityPhase::Decentralized ||
                !authority.CommitteeMayAuthorize() ||
                authority.BootstrapMayAuthorize())
                return false;
        }
        return true;
    };

    vinbeacon::AuthorityMachine continuityMachine(handoffPolicy);

    check(startDecentralizedAuthority(continuityMachine),
          "fresh historical handoff establishes decentralized continuation");

    bool acceptedContinuation = true;
    for (int height = 9; height <= 11; ++height) {
        const bool acceptedHeight = continuityMachine.Apply(height, false);
        acceptedContinuation =
            acceptedContinuation &&
            acceptedHeight &&
            continuityMachine.LastHeight() == height &&
            continuityMachine.Phase() ==
                vinbeacon::AuthorityPhase::Decentralized &&
            continuityMachine.CommitteeMayAuthorize() &&
            !continuityMachine.BootstrapMayAuthorize();
    }

    check(acceptedContinuation,
          "consecutive post-handoff heights preserve committee authority");

    check(continuityMachine.Apply(12, false) &&
          continuityMachine.LastHeight() == 12 &&
          continuityMachine.Phase() ==
              vinbeacon::AuthorityPhase::Decentralized &&
          continuityMachine.CommitteeMayAuthorize() &&
          !continuityMachine.BootstrapMayAuthorize(),
          "authority phase continues at outgoing epoch retirement boundary");

    check(!continuityMachine.Apply(14, false) &&
          continuityMachine.LastHeight() == 12 &&
          continuityMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !continuityMachine.BootstrapMayAuthorize() &&
          !continuityMachine.CommitteeMayAuthorize(),
          "skipped post-handoff height fails closed without advancing");

    check(!continuityMachine.Apply(13, false) &&
          continuityMachine.LastHeight() == 12 &&
          continuityMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !continuityMachine.BootstrapMayAuthorize() &&
          !continuityMachine.CommitteeMayAuthorize(),
          "later correct height cannot recover halted authority");

    vinbeacon::AuthorityMachine duplicateHeightMachine(handoffPolicy);

    check(continueAuthorityThroughTwelve(duplicateHeightMachine) &&
          !duplicateHeightMachine.Apply(12, false) &&
          duplicateHeightMachine.LastHeight() == 12 &&
          duplicateHeightMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !duplicateHeightMachine.BootstrapMayAuthorize() &&
          !duplicateHeightMachine.CommitteeMayAuthorize(),
          "duplicate post-handoff height fails closed");

    vinbeacon::AuthorityMachine backwardHeightMachine(handoffPolicy);

    check(continueAuthorityThroughTwelve(backwardHeightMachine) &&
          !backwardHeightMachine.Apply(11, false) &&
          backwardHeightMachine.LastHeight() == 12 &&
          backwardHeightMachine.Phase() ==
              vinbeacon::AuthorityPhase::Halted &&
          !backwardHeightMachine.BootstrapMayAuthorize() &&
          !backwardHeightMachine.CommitteeMayAuthorize(),
          "backward post-handoff height fails closed");

    vinbeacon::AuthorityMachine uninitializedAuthorityMachine(handoffPolicy);

    check(uninitializedAuthorityMachine.Phase() ==
              vinbeacon::AuthorityPhase::Uninitialized &&
          uninitializedAuthorityMachine.LastHeight() == 0 &&
          !uninitializedAuthorityMachine.BootstrapMayAuthorize() &&
          !uninitializedAuthorityMachine.CommitteeMayAuthorize(),
          "uninitialized authority grants neither authorization role");


    // VIN_HISTORICAL_INCOMING_KEY_REGRESSION_V1
    // Test-local adapter; no production API or consensus change.
    // Successor retirement is trusted fixture policy, not a VINH field.
    const int64_t successorRetirementHeight = 12;

    vinbeacon::HistoricalAuthorityPolicy extractedAuthorityPolicy;
    extractedAuthorityPolicy.activationHeight = 8;
    extractedAuthorityPolicy.successorRetirementHeight =
        successorRetirementHeight;
    extractedAuthorityPolicy.firstFragmentHeight = 2;
    extractedAuthorityPolicy.lastFragmentHeight = 4;
    extractedAuthorityPolicy.maxReplayBlocks = 12;
    extractedAuthorityPolicy.expectedDigest = digest;

    auto resolveHistoricalAuthorityKey = [&](
        const History& history,
        int selectionHeight,
        const CPubKey& trustedIssuer,
        std::vector<unsigned char>& selectedKey)
    {
        selectedKey.clear();
        if (selectionHeight < 1 ||
            selectionHeight > history.Parent()->nHeight + 1)
            return false;
        return vinbeacon::ResolveHistoricalHandoffAuthority(
            history.Parent()->GetAncestor(selectionHeight - 1),
            genesis, bootstrap, trustedIssuer, history.Reader(),
            extractedAuthorityPolicy, selectedKey);
    };

    auto signAuthorityBeacon = [&](
        int64_t height,
        const uint256& root,
        const blst_scalar& secret)
    {
        CHashWriter round(SER_GETHASH, 0);
        round << std::string(
            "VIN-CENT/REPLAY-BEACON-ROUND/experiment-v1");
        round << genesis;
        round << root;
        round << height;
        const uint256 message = round.GetHash();

        static const unsigned char dst[] =
            "VIN_CENT_BLS_TEST_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

        blst_p2 point;
        blst_hash_to_g2(
            &point, message.begin(), 32,
            dst, sizeof(dst)-1, nullptr, 0);

        blst_p2 signature;
        blst_sign_pk_in_g1(&signature, &point, &secret);

        std::vector<unsigned char> encoded(96);
        blst_p2_compress(encoded.data(), &signature);
        return encoded;
    };

    auto successorScripts = scripts;
    successorScripts.resize(12);
    History successorHistory(genesis, successorScripts);

    const uint256 authorityRoot = uint256S("1234");
    const blst_scalar incomingSecret = TestScalar(19);
    const blst_scalar unrelatedSecret = TestScalar(29);
    std::vector<unsigned char> authorityKeyBefore;
    std::vector<unsigned char> authorityKeyAtHandoff;
    std::vector<unsigned char> authorityKeyAfter;
    uint256 authoritySeed;

    check(resolveHistoricalAuthorityKey(
              successorHistory, 7, issuer.GetPubKey(), authorityKeyBefore) &&
          authorityKeyBefore == outgoingKey,
          "historical outgoing key remains authoritative before handoff");

    const auto outgoingBeaconSeven =
        signAuthorityBeacon(7, authorityRoot, outgoingSecret);

    check(vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 7, authorityKeyBefore,
              outgoingBeaconSeven, authoritySeed) &&
          !authoritySeed.IsNull(),
          "outgoing committee beacon accepted before handoff");

    authoritySeed = uint256S("99");
    const auto incomingBeaconSeven =
        signAuthorityBeacon(7, authorityRoot, incomingSecret);

    check(!vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 7, authorityKeyBefore,
              incomingBeaconSeven, authoritySeed) &&
          authoritySeed.IsNull(),
          "incoming committee beacon rejected before activation");

    check(resolveHistoricalAuthorityKey(
              successorHistory, 8, issuer.GetPubKey(), authorityKeyAtHandoff) &&
          authorityKeyAtHandoff == incomingKey,
          "historical dual approval selects incoming key at activation");

    const auto incomingBeaconEight =
        signAuthorityBeacon(8, authorityRoot, incomingSecret);

    check(vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 8, authorityKeyAtHandoff,
              incomingBeaconEight, authoritySeed) &&
          !authoritySeed.IsNull(),
          "incoming committee beacon accepted at activation");

    authoritySeed = uint256S("99");
    const auto outgoingBeaconEight =
        signAuthorityBeacon(8, authorityRoot, outgoingSecret);

    check(!vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 8, authorityKeyAtHandoff,
              outgoingBeaconEight, authoritySeed) &&
          authoritySeed.IsNull(),
          "outgoing committee beacon rejected after handoff");

    authoritySeed = uint256S("99");
    const auto unrelatedBeaconEight =
        signAuthorityBeacon(8, authorityRoot, unrelatedSecret);

    check(!vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 8, authorityKeyAtHandoff,
              unrelatedBeaconEight, authoritySeed) &&
          authoritySeed.IsNull(),
          "unrelated committee beacon rejected after handoff");

    const auto incomingBeaconNine =
        signAuthorityBeacon(9, authorityRoot, incomingSecret);

    check(resolveHistoricalAuthorityKey(
              successorHistory, 9, issuer.GetPubKey(), authorityKeyAfter) &&
          authorityKeyAfter == incomingKey &&
          vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 9, authorityKeyAfter,
              incomingBeaconNine, authoritySeed) &&
          !authoritySeed.IsNull(),
          "historical incoming key authorizes subsequent beacon");

    authoritySeed = uint256S("99");

    check(!vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 9, authorityKeyAfter,
              incomingBeaconEight, authoritySeed) &&
          authoritySeed.IsNull(),
          "incoming beacon cannot be replayed at another height");

    std::vector<unsigned char> rejectedAuthorityKey = incomingKey;

    check(!resolveHistoricalAuthorityKey(
              absent, 8, issuer.GetPubKey(), rejectedAuthorityKey) &&
          rejectedAuthorityKey.empty(),
          "missing historical handoff cannot supply incoming authority");

    rejectedAuthorityKey = incomingKey;

    check(!resolveHistoricalAuthorityKey(
              successorHistory, 8, attacker.GetPubKey(), rejectedAuthorityKey) &&
          rejectedAuthorityKey.empty(),
          "unauthorized bootstrap trust cannot supply incoming authority");

    rejectedAuthorityKey = incomingKey;

    check(!resolveHistoricalAuthorityKey(
              successorHistory, 12, issuer.GetPubKey(), rejectedAuthorityKey) &&
          rejectedAuthorityKey.empty(),
          "successor authority expires at explicit policy boundary");


    // VIN_CONFLICTING_HISTORICAL_AUTHORITY_REGRESSION_V1
    vinbeacon::CommitteeRecord futureBootstrapRotation;
    futureBootstrapRotation.genesis = genesis;
    futureBootstrapRotation.activationHeight = 12;
    futureBootstrapRotation.retirementHeight = 16;
    futureBootstrapRotation.sequence = 2;
    futureBootstrapRotation.publicKey = TestBlsKey(TestScalar(31));

    CScript futureBootstrapScript;
    const bool futureBootstrapRecordReady =
        vinbeacon::SignCommitteeRecord(futureBootstrapRotation, issuer) &&
        vinbeacon::MakeCommitteeRecordScript(
            futureBootstrapRotation, futureBootstrapScript);

    auto pendingConflictScripts = successorScripts;
    if (futureBootstrapRecordReady)
        pendingConflictScripts[5].push_back(futureBootstrapScript);
    History pendingConflictHistory(genesis, pendingConflictScripts);

    std::vector<unsigned char> conflictAuthorityKey = incomingKey;

    check(futureBootstrapRecordReady &&
          !resolveHistoricalAuthorityKey(
              pendingConflictHistory, 8,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey.empty(),
          "pending bootstrap schedule conflict blocks incoming authority");

    auto duplicateRotationScripts = successorScripts;
    duplicateRotationScripts[1].push_back(rotationScript);
    History duplicateRotationHistory(genesis, duplicateRotationScripts);
    conflictAuthorityKey = incomingKey;

    check(!resolveHistoricalAuthorityKey(
              duplicateRotationHistory, 8,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey.empty(),
          "duplicate historical VINK blocks incoming authority");

    auto lateBootstrapScripts = successorScripts;
    if (futureBootstrapRecordReady)
        lateBootstrapScripts[8].push_back(futureBootstrapScript);
    History lateBootstrapHistory(genesis, lateBootstrapScripts);
    conflictAuthorityKey.clear();

    check(futureBootstrapRecordReady &&
          resolveHistoricalAuthorityKey(
              lateBootstrapHistory, 8,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey == incomingKey,
          "future source block cannot influence activation-height resolution");

    conflictAuthorityKey = incomingKey;

    check(futureBootstrapRecordReady &&
          !resolveHistoricalAuthorityKey(
              lateBootstrapHistory, 9,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey.empty(),
          "post-handoff bootstrap VINK fails closed");

    auto malformedLateScripts = successorScripts;
    CScript malformedLateVink = futureBootstrapScript;
    malformedLateVink << OP_TRUE;
    if (futureBootstrapRecordReady)
        malformedLateScripts[8].push_back(malformedLateVink);
    History malformedLateHistory(genesis, malformedLateScripts);
    conflictAuthorityKey = incomingKey;

    check(futureBootstrapRecordReady &&
          !resolveHistoricalAuthorityKey(
              malformedLateHistory, 9,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey.empty(),
          "malformed post-handoff VINK fails closed");

    // Rebuild canonical fragments around altered certificate contents.
    // Their digest no longer matches the independently expected record.
    auto alteredAuthorityCertificate = certificate;
    if (!alteredAuthorityCertificate.committeeSignature.empty())
        alteredAuthorityCertificate.committeeSignature[20] ^= 1;

    std::vector<unsigned char> alteredAuthorityBytes;
    std::vector<CScript> alteredAuthorityFragments;

    const bool alteredAuthorityRecordReady =
        vinbeacon::EncodeHandoffCertificate(
            alteredAuthorityCertificate, alteredAuthorityBytes) &&
        vinfragments::MakeFragments(
            alteredAuthorityBytes, alteredAuthorityFragments) &&
        alteredAuthorityFragments.size() == 8;

    auto alteredAuthorityScripts = successorScripts;
    if (alteredAuthorityRecordReady) {
        alteredAuthorityScripts[2] = {
            alteredAuthorityFragments[0],
            alteredAuthorityFragments[1],
            alteredAuthorityFragments[2]
        };
        alteredAuthorityScripts[3] = {
            alteredAuthorityFragments[3],
            alteredAuthorityFragments[4],
            alteredAuthorityFragments[5]
        };
        alteredAuthorityScripts[4] = {
            alteredAuthorityFragments[6],
            alteredAuthorityFragments[7]
        };
    }
    History alteredAuthorityHistory(genesis, alteredAuthorityScripts);
    conflictAuthorityKey = incomingKey;

    check(alteredAuthorityRecordReady &&
          !resolveHistoricalAuthorityKey(
              alteredAuthorityHistory, 8,
              issuer.GetPubKey(), conflictAuthorityKey) &&
          conflictAuthorityKey.empty(),
          "altered VINH fragments cannot replace expected authority record");


    // VIN_EXPLICIT_HISTORICAL_AUTHORITY_POLICY_REGRESSION_V1
    auto rejectExtractedAuthorityPolicy = [&](
        const vinbeacon::HistoricalAuthorityPolicy& policy)
    {
        std::vector<unsigned char> key = incomingKey;
        return !vinbeacon::ResolveHistoricalHandoffAuthority(
                   successorHistory.Parent()->GetAncestor(7),
                   genesis, bootstrap, issuer.GetPubKey(),
                   successorHistory.Reader(), policy, key) &&
               key.empty();
    };

    auto invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.activationHeight = 1;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver rejects invalid activation policy");

    invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.successorRetirementHeight = 8;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver rejects empty successor epoch");

    invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.lastFragmentHeight = 8;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver rejects fragments at activation height");

    invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.firstFragmentHeight = 5;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver rejects reversed fragment interval");

    invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.maxReplayBlocks = 6;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver enforces accepted-prefix replay limit");

    std::vector<unsigned char> extractedAuthorityKey = incomingKey;
    check(!vinbeacon::ResolveHistoricalHandoffAuthority(
              nullptr, genesis, bootstrap, issuer.GetPubKey(),
              successorHistory.Reader(), extractedAuthorityPolicy,
              extractedAuthorityKey) &&
          extractedAuthorityKey.empty(),
          "extracted resolver rejects missing accepted parent");

    invalidExtractedPolicy = extractedAuthorityPolicy;
    invalidExtractedPolicy.expectedDigest[0] ^= 1;
    check(rejectExtractedAuthorityPolicy(invalidExtractedPolicy),
          "extracted resolver rejects incorrect trusted record digest");

    extractedAuthorityKey = incomingKey;
    check(!vinbeacon::ResolveHistoricalHandoffAuthority(
              successorHistory.Parent()->GetAncestor(7),
              uint256S("999"), bootstrap, issuer.GetPubKey(),
              successorHistory.Reader(), extractedAuthorityPolicy,
              extractedAuthorityKey) &&
          extractedAuthorityKey.empty(),
          "extracted resolver rejects foreign trusted genesis");


    // VIN_HISTORICAL_AUTHORITY_BRANCH_REGRESSION_V1
    const CBlockIndex* authorityBranchParent =
        successorHistory.Parent()->GetAncestor(8);

    auto resolveAuthorityBranch = [&](
        const CBlockIndex* parent,
        const vinparticipation::BlockReader& reader,
        std::vector<unsigned char>& key)
    {
        return vinbeacon::ResolveHistoricalHandoffAuthority(
            parent, genesis, bootstrap, issuer.GetPubKey(),
            reader, extractedAuthorityPolicy, key);
    };

    std::vector<unsigned char> branchAuthorityKey = outgoingKey;

    check(resolveAuthorityBranch(
              authorityBranchParent, successorHistory.Reader(),
              branchAuthorityKey) &&
          branchAuthorityKey == incomingKey,
          "direct API resolves incoming authority on supplied accepted branch");

    auto forkAuthorityScripts = successorScripts;
    forkAuthorityScripts[5].push_back(
        CScript() << OP_RETURN <<
        std::vector<unsigned char>{'A', 'P', 'P', 1});
    History forkAuthorityHistory(genesis, forkAuthorityScripts);

    const CBlockIndex* forkAuthorityParent =
        forkAuthorityHistory.Parent()->GetAncestor(8);
    branchAuthorityKey = outgoingKey;

    check(forkAuthorityParent &&
          authorityBranchParent &&
          forkAuthorityParent->GetBlockHash() !=
              authorityBranchParent->GetBlockHash() &&
          resolveAuthorityBranch(
              forkAuthorityParent, forkAuthorityHistory.Reader(),
              branchAuthorityKey) &&
          branchAuthorityKey == incomingKey,
          "independently supplied coherent fork resolves its own history");

    branchAuthorityKey = incomingKey;

    check(!resolveAuthorityBranch(
              authorityBranchParent, forkAuthorityHistory.Reader(),
              branchAuthorityKey) &&
          branchAuthorityKey.empty(),
          "original parent rejects reader from divergent branch");

    branchAuthorityKey = incomingKey;

    check(!resolveAuthorityBranch(
              forkAuthorityParent, successorHistory.Reader(),
              branchAuthorityKey) &&
          branchAuthorityKey.empty(),
          "fork parent rejects reader from original branch");

    bool unavailableAuthorityBlockRequested = false;
    const vinparticipation::BlockReader unavailableAuthorityReader =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (index.nHeight == 2) {
                unavailableAuthorityBlockRequested = true;
                return false;
            }
            return successorHistory.Reader()(index, block);
        };
    branchAuthorityKey = incomingKey;

    check(!resolveAuthorityBranch(
              authorityBranchParent, unavailableAuthorityReader,
              branchAuthorityKey) &&
          unavailableAuthorityBlockRequested &&
          branchAuthorityKey.empty(),
          "direct API rejects unavailable historical authority block");

    bool alteredAuthorityHeaderReturned = false;
    const vinparticipation::BlockReader alteredAuthorityHeaderReader =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (!successorHistory.Reader()(index, block))
                return false;
            if (index.nHeight == 3) {
                ++block.nTime;
                alteredAuthorityHeaderReturned = true;
            }
            return true;
        };
    branchAuthorityKey = incomingKey;

    check(!resolveAuthorityBranch(
              authorityBranchParent, alteredAuthorityHeaderReader,
              branchAuthorityKey) &&
          alteredAuthorityHeaderReturned &&
          branchAuthorityKey.empty(),
          "direct API rejects altered historical block header");

    bool alteredAuthorityTransactionsReturned = false;
    const vinparticipation::BlockReader alteredAuthorityTransactionsReader =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (!successorHistory.Reader()(index, block))
                return false;
            if (index.nHeight == 8) {
                CMutableTransaction insertedAuthorityTransaction;
                insertedAuthorityTransaction.vout.emplace_back(
                    0, CScript() << OP_TRUE);
                block.vtx.push_back(MakeTransactionRef(
                    std::move(insertedAuthorityTransaction)));
                alteredAuthorityTransactionsReturned = true;
            }
            return true;
        };
    branchAuthorityKey = incomingKey;

    check(!resolveAuthorityBranch(
              authorityBranchParent, alteredAuthorityTransactionsReader,
              branchAuthorityKey) &&
          alteredAuthorityTransactionsReturned &&
          branchAuthorityKey.empty(),
          "direct API rejects post-handoff transaction Merkle mismatch");

    auto* mutableAuthorityParent = successorHistory.indexes[8].get();
    auto* savedAuthorityPrevious = mutableAuthorityParent->pprev;
    mutableAuthorityParent->pprev = successorHistory.indexes[6].get();
    branchAuthorityKey = incomingKey;

    const bool brokenAuthorityAncestryAccepted =
        resolveAuthorityBranch(
            mutableAuthorityParent, successorHistory.Reader(),
            branchAuthorityKey);

    mutableAuthorityParent->pprev = savedAuthorityPrevious;

    check(!brokenAuthorityAncestryAccepted &&
          branchAuthorityKey.empty(),
          "direct API rejects broken accepted-parent ancestry");

    branchAuthorityKey = outgoingKey;

    check(resolveAuthorityBranch(
              authorityBranchParent, successorHistory.Reader(),
              branchAuthorityKey) &&
          branchAuthorityKey == incomingKey,
          "clean resolution succeeds after rejected reader and ancestry calls");


    // VIN_HISTORICAL_BEACON_WRAPPER_REGRESSION_V1
    auto verifyIntegratedHistoricalBeacon = [&](
        const CBlockIndex* parent,
        const vinparticipation::BlockReader& reader,
        const uint256& root,
        const std::vector<unsigned char>& signature,
        uint256& seed)
    {
        return vinbeacon::VerifyHistoricalBeaconAndDeriveSeed(
            parent, genesis, bootstrap, issuer.GetPubKey(),
            reader, extractedAuthorityPolicy, root, signature, seed);
    };

    auto rejectIntegratedHistoricalBeacon = [&](
        const CBlockIndex* parent,
        const vinparticipation::BlockReader& reader,
        const uint256& root,
        const std::vector<unsigned char>& signature)
    {
        uint256 rejectedSeed = uint256S("99");
        return !verifyIntegratedHistoricalBeacon(
                   parent, reader, root, signature, rejectedSeed) &&
               rejectedSeed.IsNull();
    };

    uint256 integratedBeaconSeed;
    uint256 expectedBootstrapBeaconSeed;
    uint256 expectedActivationBeaconSeed;
    uint256 expectedContinuationBeaconSeed;

    check(vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 7, outgoingKey,
              outgoingBeaconSeven, expectedBootstrapBeaconSeed) &&
          verifyIntegratedHistoricalBeacon(
              successorHistory.Parent()->GetAncestor(6),
              successorHistory.Reader(), authorityRoot,
              outgoingBeaconSeven, integratedBeaconSeed) &&
          !integratedBeaconSeed.IsNull() &&
          integratedBeaconSeed == expectedBootstrapBeaconSeed,
          "integrated wrapper accepts historical bootstrap committee beacon");

    check(vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 8, incomingKey,
              incomingBeaconEight, expectedActivationBeaconSeed) &&
          verifyIntegratedHistoricalBeacon(
              successorHistory.Parent()->GetAncestor(7),
              successorHistory.Reader(), authorityRoot,
              incomingBeaconEight, integratedBeaconSeed) &&
          !integratedBeaconSeed.IsNull() &&
          integratedBeaconSeed == expectedActivationBeaconSeed,
          "integrated wrapper accepts incoming beacon at handoff");

    check(vinbeacon::VerifyAndDeriveSeed(
              genesis, authorityRoot, 9, incomingKey,
              incomingBeaconNine, expectedContinuationBeaconSeed) &&
          verifyIntegratedHistoricalBeacon(
              authorityBranchParent, successorHistory.Reader(),
              authorityRoot, incomingBeaconNine, integratedBeaconSeed) &&
          !integratedBeaconSeed.IsNull() &&
          integratedBeaconSeed == expectedContinuationBeaconSeed,
          "integrated wrapper accepts subsequent incoming committee beacon");

    check(rejectIntegratedHistoricalBeacon(
              successorHistory.Parent()->GetAncestor(7),
              successorHistory.Reader(), authorityRoot, outgoingBeaconEight),
          "integrated wrapper rejects outgoing signer and clears seed");

    check(rejectIntegratedHistoricalBeacon(
              successorHistory.Parent()->GetAncestor(7),
              successorHistory.Reader(), authorityRoot, unrelatedBeaconEight),
          "integrated wrapper rejects unrelated signer and clears seed");

    check(rejectIntegratedHistoricalBeacon(
              authorityBranchParent, successorHistory.Reader(),
              authorityRoot, incomingBeaconEight),
          "integrated wrapper derives height and rejects replayed beacon");

    check(rejectIntegratedHistoricalBeacon(
              authorityBranchParent, successorHistory.Reader(),
              uint256S("5678"), incomingBeaconNine),
          "integrated wrapper rejects wrong frozen root and clears seed");

    check(rejectIntegratedHistoricalBeacon(
              absent.Parent(), absent.Reader(),
              authorityRoot, incomingBeaconEight),
          "integrated wrapper rejects missing handoff and clears seed");

    check(rejectIntegratedHistoricalBeacon(
              authorityBranchParent, forkAuthorityHistory.Reader(),
              authorityRoot, incomingBeaconNine),
          "integrated wrapper rejects mismatched branch reader and clears seed");

    const auto expiredIncomingBeacon =
        signAuthorityBeacon(12, authorityRoot, incomingSecret);

    check(rejectIntegratedHistoricalBeacon(
              successorHistory.Parent(), successorHistory.Reader(),
              authorityRoot, expiredIncomingBeacon),
          "integrated wrapper rejects expired authority and clears seed");

    check(rejectIntegratedHistoricalBeacon(
              nullptr, successorHistory.Reader(),
              authorityRoot, incomingBeaconEight),
          "integrated wrapper rejects missing parent and clears seed");

    check(verifyIntegratedHistoricalBeacon(
              successorHistory.Parent()->GetAncestor(7),
              successorHistory.Reader(), authorityRoot,
              incomingBeaconEight, integratedBeaconSeed) &&
          !integratedBeaconSeed.IsNull() &&
          integratedBeaconSeed == expectedActivationBeaconSeed,
          "integrated wrapper succeeds after rejected verification calls");


    // VIN_REPLAYED_HISTORICAL_ROOT_REGRESSION_V1
    const CKey replayedParticipationIssuer = TestKey(37);
    const CKey replayedNodeA = TestKey(41);
    const CKey replayedNodeB = TestKey(43);
    const CKey replayedLateNode = TestKey(47);

    auto makeReplayedRegistration = [&](
        const CKey& node, uint64_t account,
        vinpulse::Pulse& registration, CScript& script)
    {
        const auto keyId = node.GetPubKey().GetID();
        const CScript destination =
            CScript() << OP_DUP << OP_HASH160 <<
            std::vector<unsigned char>(keyId.begin(), keyId.end()) <<
            OP_EQUALVERIFY << OP_CHECKSIG;

        registration = vinpulse::Pulse();
        registration.genesis = genesis;
        registration.accountId = account;
        registration.nodeId = Hash160(destination);
        registration.enabled = true;
        registration.startHeight = 1;
        registration.endHeight = 50;
        registration.sequence = 1;

        return replayedParticipationIssuer.SignCompact(
                   vinpulse::Digest(registration),
                   registration.signature) &&
               vinpulse::MakeRegistrationScript(registration, script);
    };

    auto makeReplayedEvidence = [&](
        const CKey& node,
        const vinpulse::Pulse& registration,
        int64_t anchorHeight, const uint256& anchorHash,
        CScript& script)
    {
        vinparticipation::Evidence evidence;
        evidence.genesis = genesis;
        evidence.accountId = registration.accountId;
        evidence.nodeId = registration.nodeId;
        evidence.authorizationSequence = registration.sequence;
        evidence.authorizationDigest = vinpulse::Digest(registration);
        evidence.anchorHeight = anchorHeight;
        evidence.anchorHash = anchorHash;

        return vinparticipation::Sign(evidence, node) &&
               vinparticipation::MakeEvidenceScript(evidence, script);
    };

    vinpulse::Pulse replayedRegistrationA;
    vinpulse::Pulse replayedRegistrationB;
    vinpulse::Pulse replayedLateRegistration;
    CScript replayedRegistrationScriptA;
    CScript replayedRegistrationScriptB;
    CScript replayedLateRegistrationScript;

    const bool replayedRegistrationsReady =
        makeReplayedRegistration(
            replayedNodeA, 100, replayedRegistrationA,
            replayedRegistrationScriptA) &&
        makeReplayedRegistration(
            replayedNodeB, 200, replayedRegistrationB,
            replayedRegistrationScriptB) &&
        makeReplayedRegistration(
            replayedLateNode, 300, replayedLateRegistration,
            replayedLateRegistrationScript);

    check(replayedRegistrationsReady,
          "root fixture has three signed canonical VINP2 registrations");

    auto replayedRootScripts = successorScripts;
    if (replayedRegistrationsReady) {
        replayedRootScripts[1].push_back(replayedRegistrationScriptA);
        replayedRootScripts[1].push_back(replayedRegistrationScriptB);
        replayedRootScripts[5].push_back(replayedLateRegistrationScript);
    }
    History replayedRegistrationHistory(genesis, replayedRootScripts);

    CScript replayedEvidenceScriptA;
    CScript replayedEvidenceScriptB;

    const bool replayedInitialEvidenceReady =
        replayedRegistrationsReady &&
        makeReplayedEvidence(
            replayedNodeA, replayedRegistrationA, 1,
            replayedRegistrationHistory.hashes[1], replayedEvidenceScriptA) &&
        makeReplayedEvidence(
            replayedNodeB, replayedRegistrationB, 1,
            replayedRegistrationHistory.hashes[1], replayedEvidenceScriptB);

    check(replayedInitialEvidenceReady,
          "root fixture has signed early participation evidence");

    if (replayedInitialEvidenceReady) {
        replayedRootScripts[2].push_back(replayedEvidenceScriptA);
        replayedRootScripts[2].push_back(replayedEvidenceScriptB);
    }
    History replayedEarlyHistory(genesis, replayedRootScripts);

    CScript replayedLateEvidenceScript;
    const bool replayedLateEvidenceReady =
        replayedRegistrationsReady &&
        makeReplayedEvidence(
            replayedLateNode, replayedLateRegistration, 5,
            replayedEarlyHistory.hashes[5], replayedLateEvidenceScript);

    check(replayedLateEvidenceReady,
          "root fixture has signed participation after frozen cutoff");

    if (replayedLateEvidenceReady)
        replayedRootScripts[6].push_back(replayedLateEvidenceScript);
    History replayedRootHistory(genesis, replayedRootScripts);

    const CBlockIndex* replayedRootParent =
        replayedRootHistory.Parent()->GetAncestor(8);

    vinparticipation::ReplayState replayedGenesisState(
        genesis, replayedParticipationIssuer.GetPubKey(), 10, 10);
    vinparticipation::ReplayState replayedFrozenState = replayedGenesisState;
    vinparticipation::ReplayState replayedCurrentState = replayedGenesisState;

    uint256 replayedFrozenRoot;
    uint256 replayedCurrentRoot;
    std::vector<vinparticipation::Entry> replayedFrozenEntries;
    std::vector<vinparticipation::Entry> replayedCurrentEntries;

    const bool replayedStatesReady =
        replayedInitialEvidenceReady && replayedLateEvidenceReady &&
        vinblocksmith::ReconstructAuthorizationStates(
            replayedRootParent, replayedGenesisState,
            replayedRootHistory.Reader(), 12, 3,
            replayedFrozenState, replayedCurrentState) &&
        replayedFrozenState.Commitment(replayedFrozenRoot) &&
        replayedCurrentState.Commitment(replayedCurrentRoot) &&
        replayedFrozenState.Eligible(replayedFrozenEntries) &&
        replayedCurrentState.Eligible(replayedCurrentEntries);

    check(replayedStatesReady &&
          replayedFrozenState.Height() == 3 &&
          replayedCurrentState.Height() == 8 &&
          replayedFrozenEntries.size() == 2 &&
          replayedCurrentEntries.size() == 3 &&
          !replayedFrozenRoot.IsNull() &&
          replayedFrozenRoot != replayedCurrentRoot,
          "historical replay preserves frozen and current eligibility");

    const auto replayedFrozenBeacon =
        signAuthorityBeacon(9, replayedFrozenRoot, incomingSecret);
    uint256 replayedVerifiedSeed;
    uint256 replayedExpectedSeed;

    auto verifyReplayedRootBeacon = [&](
        const vinparticipation::BlockReader& reader,
        int64_t cutoff,
        const std::vector<unsigned char>& signature,
        uint256& seed)
    {
        return vinbeacon::VerifyReplayedHistoricalBeaconAndDeriveSeed(
            replayedRootParent, replayedGenesisState, reader,
            12, cutoff, genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, signature, seed);
    };

    auto rejectReplayedRootBeacon = [&](
        const vinparticipation::BlockReader& reader,
        int64_t cutoff,
        const std::vector<unsigned char>& signature)
    {
        uint256 seed = uint256S("99");
        return !verifyReplayedRootBeacon(reader, cutoff, signature, seed) &&
               seed.IsNull();
    };

    check(replayedStatesReady &&
          vinbeacon::VerifyAndDeriveSeed(
              genesis, replayedFrozenRoot, 9, incomingKey,
              replayedFrozenBeacon, replayedExpectedSeed) &&
          verifyReplayedRootBeacon(
              replayedRootHistory.Reader(), 3,
              replayedFrozenBeacon, replayedVerifiedSeed) &&
          !replayedVerifiedSeed.IsNull() &&
          replayedVerifiedSeed == replayedExpectedSeed,
          "replay-derived frozen root verifies historical incoming beacon");

    const auto replayedWrongRootBeacon =
        signAuthorityBeacon(9, authorityRoot, incomingSecret);

    check(rejectReplayedRootBeacon(
              replayedRootHistory.Reader(), 3, replayedWrongRootBeacon),
          "replayed wrapper rejects externally substituted root");

    const auto replayedOutgoingBeacon =
        signAuthorityBeacon(9, replayedFrozenRoot, outgoingSecret);

    check(rejectReplayedRootBeacon(
              replayedRootHistory.Reader(), 3, replayedOutgoingBeacon),
          "replayed wrapper rejects outgoing committee after handoff");

    const auto replayedCurrentRootBeacon =
        signAuthorityBeacon(9, replayedCurrentRoot, incomingSecret);

    check(rejectReplayedRootBeacon(
              replayedRootHistory.Reader(), 3, replayedCurrentRootBeacon),
          "replayed wrapper rejects current root substituted for frozen root");

    check(rejectReplayedRootBeacon(
              replayedRootHistory.Reader(), 4, replayedFrozenBeacon),
          "replayed wrapper binds beacon to trusted cutoff context");

    bool replayedMissingBlockRequested = false;
    const vinparticipation::BlockReader replayedMissingReader =
        [&](const CBlockIndex& index, CBlock& block)
        {
            if (index.nHeight == 2) {
                replayedMissingBlockRequested = true;
                return false;
            }
            return replayedRootHistory.Reader()(index, block);
        };

    check(rejectReplayedRootBeacon(
              replayedMissingReader, 3, replayedFrozenBeacon) &&
          replayedMissingBlockRequested,
          "replayed wrapper rejects unavailable participation history");

    check(rejectReplayedRootBeacon(
              successorHistory.Reader(), 3, replayedFrozenBeacon),
          "replayed wrapper rejects reader from another participation branch");

    check(verifyReplayedRootBeacon(
              replayedRootHistory.Reader(), 3,
              replayedFrozenBeacon, replayedVerifiedSeed) &&
          replayedVerifiedSeed == replayedExpectedSeed &&
          replayedGenesisState.Height() == 0 &&
          replayedGenesisState.TipHash() == genesis,
          "replayed wrapper recovers after failures without changing genesis state");


    // VIN_HANDOFF_BOUND_CANDIDATE_REGRESSION_V1
    auto makeHandoffBoundCandidate = [&](
        CBlock& output,
        uint64_t claimedAccount,
        const vinpulse::Pulse& registration,
        const CKey& node)
    {
        output = MakeBlock(
            replayedRootParent->GetBlockHash(), 9, {});

        uint256 unsignedCommitment;
        if (!vinproducer::UnsignedCandidate(output, unsignedCommitment))
            return false;

        vinproducer::Proof proof;
        proof.genesis = genesis;
        proof.height = 9;
        proof.parent = replayedRootParent->GetBlockHash();
        proof.account = claimedAccount;
        proof.node = registration.nodeId;
        proof.candidate = unsignedCommitment;

        return vinproducer::Sign(proof, node) &&
               vinproducer::AttachProof(output, proof);
    };

    auto verifyHandoffBoundCandidate = [&](
        const CBlock& candidate,
        const std::vector<unsigned char>& signature,
        int winnerCount)
    {
        return vinblocksmith::VerifyHandoffBoundAuthorization(
            replayedRootParent, replayedGenesisState,
            replayedRootHistory.Reader(), 12, 3,
            candidate, genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, signature, winnerCount);
    };

    CBlock handoffCandidateA;
    CBlock handoffCandidateB;

    const bool handoffCandidatesReady =
        makeHandoffBoundCandidate(
            handoffCandidateA, 100,
            replayedRegistrationA, replayedNodeA) &&
        makeHandoffBoundCandidate(
            handoffCandidateB, 200,
            replayedRegistrationB, replayedNodeB);

    check(handoffCandidatesReady,
          "handoff fixture creates two signed VINB candidates");

    check(handoffCandidatesReady &&
          verifyHandoffBoundCandidate(
              handoffCandidateA, replayedFrozenBeacon, 2),
          "handoff-aware authorization accepts eligible account 100");

    check(handoffCandidatesReady &&
          verifyHandoffBoundCandidate(
              handoffCandidateB, replayedFrozenBeacon, 2),
          "handoff-aware authorization accepts eligible account 200");

    CBlock handoffLateCandidate;
    const bool handoffLateCandidateReady =
        makeHandoffBoundCandidate(
            handoffLateCandidate, 300,
            replayedLateRegistration, replayedLateNode);

    check(handoffLateCandidateReady &&
          !verifyHandoffBoundCandidate(
              handoffLateCandidate, replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects account joining after freeze");

    CBlock handoffImpersonationCandidate;
    const bool handoffImpersonationReady =
        makeHandoffBoundCandidate(
            handoffImpersonationCandidate, 200,
            replayedRegistrationA, replayedNodeA);

    check(handoffImpersonationReady &&
          !verifyHandoffBoundCandidate(
              handoffImpersonationCandidate, replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects account impersonation");

    CBlock handoffTamperedCandidate = handoffCandidateA;
    bool handoffRewardChanged = false;
    if (!handoffTamperedCandidate.vtx.empty() &&
        handoffTamperedCandidate.vtx[0] &&
        !handoffTamperedCandidate.vtx[0]->vout.empty()) {
        CMutableTransaction changedCoinbase(*handoffTamperedCandidate.vtx[0]);
        ++changedCoinbase.vout[0].nValue;
        handoffTamperedCandidate.vtx[0] =
            MakeTransactionRef(std::move(changedCoinbase));
        handoffTamperedCandidate.hashMerkleRoot =
            BlockMerkleRoot(handoffTamperedCandidate);
        handoffRewardChanged = true;
    }

    check(handoffCandidatesReady && handoffRewardChanged &&
          !verifyHandoffBoundCandidate(
              handoffTamperedCandidate, replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects signed candidate tampering");

    check(!verifyHandoffBoundCandidate(
              MakeBlock(replayedRootParent->GetBlockHash(), 9, {}),
              replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects missing VINB proof");

    check(handoffCandidatesReady &&
          !verifyHandoffBoundCandidate(
              handoffCandidateA, replayedOutgoingBeacon, 2),
          "handoff-aware authorization rejects outgoing committee beacon");

    CBlock handoffWrongParent = handoffCandidateA;
    handoffWrongParent.hashPrevBlock = genesis;

    check(handoffCandidatesReady &&
          !verifyHandoffBoundCandidate(
              handoffWrongParent, replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects wrong candidate parent");

    CBlock handoffWrongHeight = handoffCandidateA;
    handoffWrongHeight.nHeight = 10;

    check(handoffCandidatesReady &&
          !verifyHandoffBoundCandidate(
              handoffWrongHeight, replayedFrozenBeacon, 2),
          "handoff-aware authorization rejects wrong candidate height");

    check(handoffCandidatesReady &&
          !verifyHandoffBoundCandidate(
              handoffCandidateA, replayedFrozenBeacon, 0),
          "handoff-aware authorization rejects zero winner count");

    std::vector<uint64_t> handoffSingleWinner;
    const bool handoffSingleSelectionReady =
        replayedFrozenState.SelectBlocksmithAccounts(
            replayedExpectedSeed, 1, handoffSingleWinner);
    const bool handoffAccountAWins =
        !handoffSingleWinner.empty() && handoffSingleWinner[0] == 100;

    const CBlock& handoffSelectedCandidate =
        handoffAccountAWins ? handoffCandidateA : handoffCandidateB;
    const CBlock& handoffUnselectedCandidate =
        handoffAccountAWins ? handoffCandidateB : handoffCandidateA;

    check(handoffCandidatesReady &&
          handoffSingleSelectionReady &&
          (handoffSingleWinner == std::vector<uint64_t>{100} ||
           handoffSingleWinner == std::vector<uint64_t>{200}) &&
          verifyHandoffBoundCandidate(
              handoffSelectedCandidate, replayedFrozenBeacon, 1) &&
          !verifyHandoffBoundCandidate(
              handoffUnselectedCandidate, replayedFrozenBeacon, 1),
          "handoff-aware authorization enforces selected account policy");


    // VIN_HANDOFF_CURRENT_REVOCATION_REGRESSION_V1
    const CKey revocationSiblingNode = TestKey(49);
    vinpulse::Pulse revocationSiblingRegistration;
    CScript revocationSiblingRegistrationScript;

    const bool revocationSiblingReady =
        makeReplayedRegistration(
            revocationSiblingNode, 100,
            revocationSiblingRegistration,
            revocationSiblingRegistrationScript);

    check(revocationSiblingReady,
          "revocation fixture signs second node for account 100");

    // Build fresh ancestry and re-sign every anchor-dependent evidence record.
    auto revocationScripts = successorScripts;
    if (replayedRegistrationsReady && revocationSiblingReady) {
        revocationScripts[1].push_back(replayedRegistrationScriptA);
        revocationScripts[1].push_back(replayedRegistrationScriptB);
        revocationScripts[1].push_back(revocationSiblingRegistrationScript);
        revocationScripts[5].push_back(replayedLateRegistrationScript);
    }
    History revocationRegistrationHistory(genesis, revocationScripts);

    CScript revocationEvidenceA;
    CScript revocationEvidenceB;
    CScript revocationSiblingEvidence;

    const bool revocationEarlyEvidenceReady =
        replayedRegistrationsReady && revocationSiblingReady &&
        makeReplayedEvidence(
            replayedNodeA, replayedRegistrationA, 1,
            revocationRegistrationHistory.hashes[1], revocationEvidenceA) &&
        makeReplayedEvidence(
            replayedNodeB, replayedRegistrationB, 1,
            revocationRegistrationHistory.hashes[1], revocationEvidenceB) &&
        makeReplayedEvidence(
            revocationSiblingNode, revocationSiblingRegistration, 1,
            revocationRegistrationHistory.hashes[1],
            revocationSiblingEvidence);

    check(revocationEarlyEvidenceReady,
          "revocation fixture signs three qualifying nodes before freeze");

    if (revocationEarlyEvidenceReady) {
        revocationScripts[2].push_back(revocationEvidenceA);
        revocationScripts[2].push_back(revocationEvidenceB);
        revocationScripts[2].push_back(revocationSiblingEvidence);
    }
    History revocationEarlyHistory(genesis, revocationScripts);

    CScript revocationLateEvidence;
    auto revocationRecord = replayedRegistrationA;
    revocationRecord.enabled = false;
    revocationRecord.sequence = 2;
    revocationRecord.signature.clear();
    CScript revocationRecordScript;

    const bool revocationUpdatesReady =
        revocationEarlyEvidenceReady &&
        makeReplayedEvidence(
            replayedLateNode, replayedLateRegistration, 5,
            revocationEarlyHistory.hashes[5], revocationLateEvidence) &&
        replayedParticipationIssuer.SignCompact(
            vinpulse::Digest(revocationRecord), revocationRecord.signature) &&
        vinpulse::MakeRegistrationScript(
            revocationRecord, revocationRecordScript);

    check(revocationUpdatesReady,
          "late participation and post-freeze node revocation signed");

    if (revocationUpdatesReady) {
        revocationScripts[6].push_back(revocationLateEvidence);
        revocationScripts[7].push_back(revocationRecordScript);
    }
    History revocationHistory(genesis, revocationScripts);
    const CBlockIndex* revocationParent =
        revocationHistory.Parent()->GetAncestor(8);

    vinparticipation::ReplayState revocationFrozen = replayedGenesisState;
    vinparticipation::ReplayState revocationCurrent = replayedGenesisState;
    std::vector<vinparticipation::Entry> revocationFrozenEntries;
    std::vector<vinparticipation::Entry> revocationCurrentEntries;
    uint256 revocationFrozenRoot;

    const bool revocationStatesReady =
        revocationUpdatesReady &&
        vinblocksmith::ReconstructAuthorizationStates(
            revocationParent, replayedGenesisState,
            revocationHistory.Reader(), 12, 3,
            revocationFrozen, revocationCurrent) &&
        revocationFrozen.Commitment(revocationFrozenRoot) &&
        revocationFrozen.Eligible(revocationFrozenEntries) &&
        revocationCurrent.Eligible(revocationCurrentEntries);

    auto revocationContains = [](
        const std::vector<vinparticipation::Entry>& entries,
        uint64_t account, const uint160& node)
    {
        return std::any_of(
            entries.begin(), entries.end(),
            [&](const vinparticipation::Entry& entry) {
                return entry.accountId == account && entry.nodeId == node;
            });
    };

    check(revocationStatesReady &&
          revocationFrozenEntries.size() == 3 &&
          revocationCurrentEntries.size() == 3 &&
          revocationContains(
              revocationFrozenEntries, 100, replayedRegistrationA.nodeId) &&
          !revocationContains(
              revocationCurrentEntries, 100, replayedRegistrationA.nodeId) &&
          revocationContains(
              revocationCurrentEntries, 100,
              revocationSiblingRegistration.nodeId) &&
          revocationContains(
              revocationCurrentEntries, 200, replayedRegistrationB.nodeId) &&
          revocationContains(
              revocationCurrentEntries, 300, replayedLateRegistration.nodeId),
          "frozen membership retained while current state excludes revoked node");

    const auto revocationBeacon =
        signAuthorityBeacon(9, revocationFrozenRoot, incomingSecret);
    uint256 revocationSeed;
    std::vector<uint64_t> revocationAccounts;

    const bool revocationSelectionReady =
        revocationStatesReady &&
        vinbeacon::VerifyReplayedHistoricalBeaconAndDeriveSeed(
            revocationParent, replayedGenesisState,
            revocationHistory.Reader(), 12, 3,
            genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, revocationBeacon, revocationSeed) &&
        revocationFrozen.SelectBlocksmithAccounts(
            revocationSeed, 2, revocationAccounts);

    std::sort(revocationAccounts.begin(), revocationAccounts.end());

    check(revocationSelectionReady &&
          revocationAccounts == std::vector<uint64_t>({100, 200}),
          "multiple frozen nodes still give account 100 one selection entry");

    auto makeRevocationCandidate = [&](
        CBlock& output,
        const vinpulse::Pulse& registration,
        const CKey& node)
    {
        output = MakeBlock(revocationParent->GetBlockHash(), 9, {});
        uint256 commitment;
        if (!vinproducer::UnsignedCandidate(output, commitment))
            return false;

        vinproducer::Proof proof;
        proof.genesis = genesis;
        proof.height = 9;
        proof.parent = revocationParent->GetBlockHash();
        proof.account = registration.accountId;
        proof.node = registration.nodeId;
        proof.candidate = commitment;

        return vinproducer::Sign(proof, node) &&
               vinproducer::AttachProof(output, proof);
    };

    CBlock revocationCandidateA;
    CBlock revocationSiblingCandidate;
    CBlock revocationCandidateB;
    CBlock revocationLateCandidate;

    const bool revocationCandidatesReady =
        makeRevocationCandidate(
            revocationCandidateA, replayedRegistrationA, replayedNodeA) &&
        makeRevocationCandidate(
            revocationSiblingCandidate,
            revocationSiblingRegistration, revocationSiblingNode) &&
        makeRevocationCandidate(
            revocationCandidateB, replayedRegistrationB, replayedNodeB) &&
        makeRevocationCandidate(
            revocationLateCandidate, replayedLateRegistration, replayedLateNode);

    check(revocationCandidatesReady,
          "revocation fixture creates four signed VINB candidates");

    auto verifyRevocationCandidate = [&](const CBlock& candidate)
    {
        return vinblocksmith::VerifyHandoffBoundAuthorization(
            revocationParent, replayedGenesisState,
            revocationHistory.Reader(), 12, 3,
            candidate, genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, revocationBeacon, 2);
    };

    check(revocationSelectionReady && revocationCandidatesReady &&
          !verifyRevocationCandidate(revocationCandidateA),
          "handoff-aware path rejects revoked node of selected account");

    check(revocationSelectionReady && revocationCandidatesReady &&
          verifyRevocationCandidate(revocationSiblingCandidate),
          "handoff-aware path accepts remaining qualified node of account 100");

    check(revocationSelectionReady && revocationCandidatesReady &&
          verifyRevocationCandidate(revocationCandidateB),
          "handoff-aware path preserves unaffected selected account 200");

    check(revocationSelectionReady && revocationCandidatesReady &&
          !verifyRevocationCandidate(revocationLateCandidate),
          "current qualification cannot admit account absent from frozen selection");


    // VIN_STRANDED_ACCOUNT_NO_FALLBACK_REGRESSION_V1
    std::vector<uint64_t> strandedFrozenAccounts;
    const bool strandedSelectionReady =
        revocationSelectionReady &&
        revocationFrozen.SelectBlocksmithAccounts(
            revocationSeed, 1, strandedFrozenAccounts);

    check(strandedSelectionReady &&
          (strandedFrozenAccounts == std::vector<uint64_t>{100} ||
           strandedFrozenAccounts == std::vector<uint64_t>{200}),
          "no-fallback fixture determines one frozen selected account");

    const bool strandedSelectsAccount100 =
        strandedFrozenAccounts == std::vector<uint64_t>{100};
    const uint64_t strandedSelectedAccount =
        strandedSelectsAccount100 ? 100 : 200;
    const uint64_t strandedOtherAccount =
        strandedSelectsAccount100 ? 200 : 100;

    // Node A is already revoked in revocationScripts.
    // Revoke the selected account's remaining node.
    auto strandedRevocationRecord =
        strandedSelectsAccount100
            ? revocationSiblingRegistration
            : replayedRegistrationB;
    strandedRevocationRecord.enabled = false;
    strandedRevocationRecord.sequence = 2;
    strandedRevocationRecord.signature.clear();
    CScript strandedRevocationScript;

    const bool strandedRevocationReady =
        strandedSelectionReady &&
        replayedParticipationIssuer.SignCompact(
            vinpulse::Digest(strandedRevocationRecord),
            strandedRevocationRecord.signature) &&
        vinpulse::MakeRegistrationScript(
            strandedRevocationRecord, strandedRevocationScript);

    check(strandedRevocationReady,
          "selected account remaining-node revocation signed");

    auto strandedScripts = revocationScripts;
    if (strandedRevocationReady)
        strandedScripts[7].push_back(strandedRevocationScript);
    History strandedHistory(genesis, strandedScripts);
    const CBlockIndex* strandedParent =
        strandedHistory.Parent()->GetAncestor(8);

    vinparticipation::ReplayState strandedFrozen = replayedGenesisState;
    vinparticipation::ReplayState strandedCurrent = replayedGenesisState;
    std::vector<vinparticipation::Entry> strandedCurrentEntries;
    uint256 strandedFrozenRoot;

    const bool strandedStatesReady =
        strandedRevocationReady &&
        vinblocksmith::ReconstructAuthorizationStates(
            strandedParent, replayedGenesisState,
            strandedHistory.Reader(), 12, 3,
            strandedFrozen, strandedCurrent) &&
        strandedFrozen.Commitment(strandedFrozenRoot) &&
        strandedCurrent.Eligible(strandedCurrentEntries);

    const bool strandedSelectedStillQualified = std::any_of(
        strandedCurrentEntries.begin(), strandedCurrentEntries.end(),
        [&](const vinparticipation::Entry& entry) {
            return entry.accountId == strandedSelectedAccount;
        });
    const bool strandedOtherStillQualified = std::any_of(
        strandedCurrentEntries.begin(), strandedCurrentEntries.end(),
        [&](const vinparticipation::Entry& entry) {
            return entry.accountId == strandedOtherAccount;
        });

    check(strandedStatesReady &&
          strandedFrozenRoot == revocationFrozenRoot &&
          strandedCurrentEntries.size() == 2 &&
          !strandedSelectedStillQualified &&
          strandedOtherStillQualified,
          "selected frozen account has no currently qualified nodes");

    uint256 strandedSeed;
    std::vector<uint64_t> strandedRecheckedAccounts;

    const bool strandedBeaconReady =
        strandedStatesReady &&
        vinbeacon::VerifyReplayedHistoricalBeaconAndDeriveSeed(
            strandedParent, replayedGenesisState,
            strandedHistory.Reader(), 12, 3,
            genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, revocationBeacon, strandedSeed) &&
        strandedFrozen.SelectBlocksmithAccounts(
            strandedSeed, 1, strandedRecheckedAccounts);

    check(strandedBeaconReady &&
          strandedSeed == revocationSeed &&
          strandedRecheckedAccounts == strandedFrozenAccounts,
          "post-freeze revocation does not redraw frozen selection");

    auto makeStrandedCandidate = [&](
        CBlock& output,
        const vinpulse::Pulse& registration,
        const CKey& node)
    {
        output = MakeBlock(strandedParent->GetBlockHash(), 9, {});
        uint256 commitment;
        if (!vinproducer::UnsignedCandidate(output, commitment))
            return false;

        vinproducer::Proof proof;
        proof.genesis = genesis;
        proof.height = 9;
        proof.parent = strandedParent->GetBlockHash();
        proof.account = registration.accountId;
        proof.node = registration.nodeId;
        proof.candidate = commitment;

        return vinproducer::Sign(proof, node) &&
               vinproducer::AttachProof(output, proof);
    };

    CBlock strandedCandidateA;
    CBlock strandedSiblingCandidate;
    CBlock strandedCandidateB;
    CBlock strandedLateCandidate;

    const bool strandedCandidatesReady =
        makeStrandedCandidate(
            strandedCandidateA, replayedRegistrationA, replayedNodeA) &&
        makeStrandedCandidate(
            strandedSiblingCandidate,
            revocationSiblingRegistration, revocationSiblingNode) &&
        makeStrandedCandidate(
            strandedCandidateB, replayedRegistrationB, replayedNodeB) &&
        makeStrandedCandidate(
            strandedLateCandidate, replayedLateRegistration, replayedLateNode);

    check(strandedCandidatesReady,
          "no-fallback fixture creates candidates bound to updated parent");

    auto verifyStrandedCandidate = [&](
        const CBlock& candidate, int winnerCount)
    {
        return vinblocksmith::VerifyHandoffBoundAuthorization(
            strandedParent, replayedGenesisState,
            strandedHistory.Reader(), 12, 3,
            candidate, genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, revocationBeacon, winnerCount);
    };

    const CBlock& strandedSelectedCandidate =
        strandedSelectsAccount100 ? strandedCandidateA : strandedCandidateB;
    const CBlock& strandedOtherCandidate =
        strandedSelectsAccount100 ? strandedCandidateB : strandedSiblingCandidate;

    check(strandedBeaconReady && strandedCandidatesReady &&
          !verifyStrandedCandidate(strandedSelectedCandidate, 1) &&
          (!strandedSelectsAccount100 ||
           !verifyStrandedCandidate(strandedSiblingCandidate, 1)),
          "selected account cannot produce after all its nodes are revoked");

    check(strandedBeaconReady && strandedCandidatesReady &&
          !verifyStrandedCandidate(strandedOtherCandidate, 1),
          "qualified unselected account cannot become fallback producer");

    check(strandedBeaconReady && strandedCandidatesReady &&
          !verifyStrandedCandidate(strandedLateCandidate, 1),
          "late qualified account cannot become fallback producer");

    check(strandedBeaconReady && strandedCandidatesReady &&
          verifyStrandedCandidate(strandedOtherCandidate, 2),
          "unaffected account remains valid when explicitly selected by policy");

    std::vector<uint64_t> strandedCurrentRedraw;
    const bool strandedCurrentRedrawReady =
        strandedCurrent.SelectBlocksmithAccounts(
            strandedSeed, 1, strandedCurrentRedraw);
    const bool strandedRedrawIsLate =
        strandedCurrentRedraw == std::vector<uint64_t>{300};
    const CBlock& strandedRedrawCandidate =
        strandedRedrawIsLate ? strandedLateCandidate : strandedOtherCandidate;

    check(strandedBeaconReady && strandedCandidatesReady &&
          strandedCurrentRedrawReady &&
          (strandedCurrentRedraw == std::vector<uint64_t>{strandedOtherAccount} ||
           strandedCurrentRedraw == std::vector<uint64_t>{300}) &&
          strandedCurrentRedraw != strandedFrozenAccounts &&
          !verifyStrandedCandidate(strandedRedrawCandidate, 1),
          "current-only redraw cannot replace frozen selected account");


    // VIN_HANDOFF_REPLAY_LIMIT_REGRESSION_V1
    auto boundedAuthorityPolicy = extractedAuthorityPolicy;
    boundedAuthorityPolicy.maxReplayBlocks = 8;

    auto verifyBoundedHandoffCandidate = [&](
        size_t participationBudget,
        int64_t cutoff,
        const vinbeacon::HistoricalAuthorityPolicy& policy,
        const vinparticipation::BlockReader& reader)
    {
        return vinblocksmith::VerifyHandoffBoundAuthorization(
            replayedRootParent, replayedGenesisState,
            reader, participationBudget, cutoff,
            handoffCandidateA, genesis, bootstrap, issuer.GetPubKey(),
            policy, replayedFrozenBeacon, 2);
    };

    uint256 boundedGenesisRootBefore;
    const bool boundedGenesisRecorded =
        replayedGenesisState.Commitment(boundedGenesisRootBefore);
    const uint256 boundedCandidateHashBefore = handoffCandidateA.GetHash();

    check(handoffCandidatesReady && boundedGenesisRecorded &&
          replayedRootParent->nHeight == 8 &&
          verifyBoundedHandoffCandidate(
              8, 3, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization accepts exact replay limits");

    check(!verifyBoundedHandoffCandidate(
              7, 3, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects insufficient participation budget");

    check(!verifyBoundedHandoffCandidate(
              0, 3, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects zero participation budget");

    auto insufficientAuthorityPolicy = boundedAuthorityPolicy;
    insufficientAuthorityPolicy.maxReplayBlocks = 7;

    check(!verifyBoundedHandoffCandidate(
              8, 3, insufficientAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects insufficient authority budget");

    check(!verifyBoundedHandoffCandidate(
              8, 8, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects cutoff equal to parent height");

    check(!verifyBoundedHandoffCandidate(
              8, 9, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects cutoff beyond parent height");

    check(!verifyBoundedHandoffCandidate(
              8, -1, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects negative cutoff");

    check(!verifyBoundedHandoffCandidate(
              8, 4, boundedAuthorityPolicy, replayedRootHistory.Reader()),
          "candidate authorization rejects beacon from different cutoff");

    const vinparticipation::BlockReader absentBoundedReader;

    check(!verifyBoundedHandoffCandidate(
              8, 3, boundedAuthorityPolicy, absentBoundedReader),
          "candidate authorization rejects absent historical reader");

    uint256 boundedGenesisRootAfter;

    check(verifyBoundedHandoffCandidate(
              8, 3, boundedAuthorityPolicy, replayedRootHistory.Reader()) &&
          replayedGenesisState.Commitment(boundedGenesisRootAfter) &&
          boundedGenesisRootAfter == boundedGenesisRootBefore &&
          replayedGenesisState.Height() == 0 &&
          replayedGenesisState.TipHash() == genesis &&
          handoffCandidateA.GetHash() == boundedCandidateHashBefore,
          "candidate authorization recovers without changing trusted inputs");


    // VIN_HANDOFF_MALFORMED_CANDIDATE_REGRESSION_V1
    vinproducer::Proof structuralOriginalProof;
    uint256 structuralUnsignedCommitment;
    std::vector<unsigned char> structuralProofPayload;

    bool structuralFixtureReady =
        handoffCandidatesReady &&
        vinproducer::ExtractProof(
            handoffCandidateA, structuralOriginalProof,
            structuralUnsignedCommitment);

    if (structuralFixtureReady) {
        const CScript& script =
            handoffCandidateA.vtx[0]->vout.back().scriptPubKey;
        auto cursor = script.begin();
        opcodetype opcode;
        structuralFixtureReady =
            script.GetOp(cursor, opcode) &&
            opcode == OP_RETURN &&
            script.GetOp(cursor, opcode, structuralProofPayload) &&
            cursor == script.end() &&
            structuralProofPayload.size() == 202;
    }

    check(structuralFixtureReady &&
          verifyHandoffBoundCandidate(
              handoffCandidateA, replayedFrozenBeacon, 2),
          "structural fixture starts with valid canonical VINB authorization");

    auto changeStructuralCoinbase = [&](
        const std::function<void(CMutableTransaction&)>& edit)
    {
        CBlock changed = handoffCandidateA;
        if (structuralFixtureReady) {
            CMutableTransaction coinbase(*changed.vtx[0]);
            edit(coinbase);
            changed.vtx[0] = MakeTransactionRef(std::move(coinbase));
            changed.hashMerkleRoot = BlockMerkleRoot(changed);
        }
        return changed;
    };

    CBlock structuralDuplicate = changeStructuralCoinbase(
        [](CMutableTransaction& coinbase)
        {
            const CTxOut duplicate = coinbase.vout.back();
            coinbase.vout.push_back(duplicate);
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralDuplicate, replayedFrozenBeacon, 2),
          "final authorization rejects duplicate VINB outputs");

    CBlock structuralMisplaced = handoffCandidateA;
    if (structuralFixtureReady) {
        CMutableTransaction coinbase(*structuralMisplaced.vtx[0]);
        const CTxOut movedProof = coinbase.vout.back();
        coinbase.vout.pop_back();
        structuralMisplaced.vtx[0] =
            MakeTransactionRef(std::move(coinbase));

        CMutableTransaction ordinary;
        ordinary.vout.push_back(movedProof);
        structuralMisplaced.vtx.push_back(
            MakeTransactionRef(std::move(ordinary)));
        structuralMisplaced.hashMerkleRoot =
            BlockMerkleRoot(structuralMisplaced);
    }

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralMisplaced, replayedFrozenBeacon, 2),
          "final authorization rejects VINB outside coinbase");

    CBlock structuralNonfinal = changeStructuralCoinbase(
        [](CMutableTransaction& coinbase)
        {
            coinbase.vout.emplace_back(0, CScript() << OP_TRUE);
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralNonfinal, replayedFrozenBeacon, 2),
          "final authorization rejects nonfinal coinbase VINB");

    CBlock structuralNonzero = changeStructuralCoinbase(
        [](CMutableTransaction& coinbase)
        {
            coinbase.vout.back().nValue = 1;
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralNonzero, replayedFrozenBeacon, 2),
          "final authorization rejects nonzero VINB output value");

    CBlock structuralTrailingOpcode = changeStructuralCoinbase(
        [](CMutableTransaction& coinbase)
        {
            coinbase.vout.back().scriptPubKey << OP_TRUE;
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralTrailingOpcode, replayedFrozenBeacon, 2),
          "final authorization rejects trailing opcode in VINB script");

    CBlock structuralNonminimal = changeStructuralCoinbase(
        [&](CMutableTransaction& coinbase)
        {
            CScript nonminimal;
            nonminimal.push_back(OP_RETURN);
            nonminimal.push_back(OP_PUSHDATA2);
            nonminimal.push_back(
                static_cast<unsigned char>(structuralProofPayload.size()));
            nonminimal.push_back(0);
            nonminimal.insert(
                nonminimal.end(),
                structuralProofPayload.begin(),
                structuralProofPayload.end());
            coinbase.vout.back().scriptPubKey = nonminimal;
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralNonminimal, replayedFrozenBeacon, 2),
          "final authorization rejects noncanonical VINB data push");

    CBlock structuralWrongVersion = changeStructuralCoinbase(
        [&](CMutableTransaction& coinbase)
        {
            auto bytes = structuralProofPayload;
            bytes[4] = 2;
            coinbase.vout.back().scriptPubKey =
                CScript() << OP_RETURN << bytes;
        });

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralWrongVersion, replayedFrozenBeacon, 2),
          "final authorization rejects unsupported VINB version");

    // Do not run a Merkle calculation over intentionally null references.
    CBlock structuralNullTransaction = handoffCandidateA;
    structuralNullTransaction.vtx.push_back(CTransactionRef());

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralNullTransaction, replayedFrozenBeacon, 2),
          "final authorization safely rejects null transaction reference");

    CBlock structuralEmpty = handoffCandidateA;
    structuralEmpty.vtx.clear();

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralEmpty, replayedFrozenBeacon, 2),
          "final authorization safely rejects empty candidate transaction list");

    CBlock structuralWrongMerkle = handoffCandidateA;
    structuralWrongMerkle.hashMerkleRoot.begin()[0] ^= 1;

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralWrongMerkle, replayedFrozenBeacon, 2),
          "final authorization rejects candidate Merkle-root mismatch");

    CBlock structuralMutatedMerkle = handoffCandidateA;
    bool structuralMutationDetected = false;
    if (structuralFixtureReady) {
        CMutableTransaction filler;
        filler.vout.emplace_back(1, CScript() << OP_TRUE);
        structuralMutatedMerkle.vtx.push_back(
            MakeTransactionRef(std::move(filler)));

        CMutableTransaction duplicated;
        duplicated.vout.emplace_back(2, CScript() << OP_TRUE);
        const auto duplicateReference =
            MakeTransactionRef(std::move(duplicated));
        structuralMutatedMerkle.vtx.push_back(duplicateReference);
        structuralMutatedMerkle.vtx.push_back(duplicateReference);

        structuralMutatedMerkle.hashMerkleRoot =
            BlockMerkleRoot(
                structuralMutatedMerkle, &structuralMutationDetected);
    }

    check(structuralFixtureReady &&
          structuralMutationDetected &&
          !verifyHandoffBoundCandidate(
              structuralMutatedMerkle, replayedFrozenBeacon, 2),
          "final authorization rejects mutated candidate Merkle tree");

    CBlock structuralNullCoinbase = handoffCandidateA;
    if (structuralFixtureReady)
        structuralNullCoinbase.vtx[0] = CTransactionRef();

    check(structuralFixtureReady &&
          !verifyHandoffBoundCandidate(
              structuralNullCoinbase, replayedFrozenBeacon, 2),
          "final authorization safely rejects null coinbase reference");

    check(structuralFixtureReady &&
          verifyHandoffBoundCandidate(
              handoffCandidateA, replayedFrozenBeacon, 2),
          "valid candidate remains authorized after malformed-candidate calls");


    // VIN_FIXED_CANDIDATE_COMMITMENT_REGRESSION_V1
    // These checks establish producer authorization only, not PoW validity.
    vinproducer::Proof commitmentBaselineProof;
    uint256 commitmentBaselineUnsigned;

    const bool commitmentBaselineReady =
        handoffCandidatesReady &&
        vinproducer::ExtractProof(
            handoffCandidateA, commitmentBaselineProof,
            commitmentBaselineUnsigned);

    check(commitmentBaselineReady &&
          !commitmentBaselineUnsigned.IsNull() &&
          verifyHandoffBoundCandidate(
              handoffCandidateA, replayedFrozenBeacon, 2),
          "commitment fixture starts with authenticated fixed candidate");

    auto unchangedAuthorizedCommitment = [&](const CBlock& candidate)
    {
        vinproducer::Proof proof;
        uint256 commitment;
        return vinproducer::ExtractProof(candidate, proof, commitment) &&
               commitment == commitmentBaselineUnsigned &&
               vinproducer::Digest(proof) ==
                   vinproducer::Digest(commitmentBaselineProof) &&
               verifyHandoffBoundCandidate(
                   candidate, replayedFrozenBeacon, 2);
    };

    CBlock commitmentNonce = handoffCandidateA;
    commitmentNonce.nNonce ^= 1;

    check(commitmentBaselineReady &&
          unchangedAuthorizedCommitment(commitmentNonce),
          "documented nNonce exclusion preserves producer authorization");

    CBlock commitmentNonce64 = handoffCandidateA;
    commitmentNonce64.nNonce64 ^= 1;

    check(commitmentBaselineReady &&
          unchangedAuthorizedCommitment(commitmentNonce64),
          "documented nNonce64 exclusion preserves producer authorization");

    CBlock commitmentMix = handoffCandidateA;
    commitmentMix.mix_hash.begin()[0] ^= 1;

    check(commitmentBaselineReady &&
          unchangedAuthorizedCommitment(commitmentMix),
          "documented mix_hash exclusion preserves producer authorization");

    CBlock commitmentVersion = handoffCandidateA;
    commitmentVersion.nVersion ^= 1;

    check(commitmentBaselineReady &&
          !verifyHandoffBoundCandidate(
              commitmentVersion, replayedFrozenBeacon, 2),
          "fixed candidate binds block version");

    CBlock commitmentTime = handoffCandidateA;
    ++commitmentTime.nTime;

    check(commitmentBaselineReady &&
          !verifyHandoffBoundCandidate(
              commitmentTime, replayedFrozenBeacon, 2),
          "fixed candidate binds block timestamp");

    CBlock commitmentBits = handoffCandidateA;
    commitmentBits.nBits ^= 1;

    check(commitmentBaselineReady &&
          !verifyHandoffBoundCandidate(
              commitmentBits, replayedFrozenBeacon, 2),
          "fixed candidate binds difficulty bits");

    CBlock commitmentCoinbase = handoffCandidateA;
    bool commitmentCoinbaseChanged = false;
    if (commitmentBaselineReady) {
        CMutableTransaction coinbase(*commitmentCoinbase.vtx[0]);
        coinbase.vin[0].scriptSig << OP_0;
        commitmentCoinbase.vtx[0] =
            MakeTransactionRef(std::move(coinbase));
        commitmentCoinbase.hashMerkleRoot =
            BlockMerkleRoot(commitmentCoinbase);
        commitmentCoinbaseChanged = true;
    }

    check(commitmentBaselineReady && commitmentCoinbaseChanged &&
          !verifyHandoffBoundCandidate(
              commitmentCoinbase, replayedFrozenBeacon, 2),
          "fixed candidate binds coinbase input contents");

    CBlock commitmentTransactions = handoffCandidateA;
    if (commitmentBaselineReady) {
        CMutableTransaction extra;
        extra.vout.emplace_back(0, CScript() << OP_TRUE);
        commitmentTransactions.vtx.push_back(
            MakeTransactionRef(std::move(extra)));
        commitmentTransactions.hashMerkleRoot =
            BlockMerkleRoot(commitmentTransactions);
    }

    check(commitmentBaselineReady &&
          !verifyHandoffBoundCandidate(
              commitmentTransactions, replayedFrozenBeacon, 2),
          "fixed candidate binds transaction contents and count");

    CBlock commitmentBadSignature = handoffCandidateA;
    auto commitmentAlteredProof = commitmentBaselineProof;
    CScript commitmentAlteredProofScript;
    bool commitmentAlteredSignatureReady = false;

    if (commitmentBaselineReady &&
        commitmentAlteredProof.signature.size() == 65) {
        commitmentAlteredProof.signature[20] ^= 1;
        commitmentAlteredSignatureReady =
            vinproducer::MakeProofScript(
                commitmentAlteredProof, commitmentAlteredProofScript);

        if (commitmentAlteredSignatureReady) {
            CMutableTransaction coinbase(*commitmentBadSignature.vtx[0]);
            coinbase.vout.back().scriptPubKey = commitmentAlteredProofScript;
            commitmentBadSignature.vtx[0] =
                MakeTransactionRef(std::move(coinbase));
            commitmentBadSignature.hashMerkleRoot =
                BlockMerkleRoot(commitmentBadSignature);
        }
    }

    vinproducer::Proof commitmentReparsedProof;
    uint256 commitmentReparsedUnsigned;

    check(commitmentAlteredSignatureReady &&
          vinproducer::ExtractProof(
              commitmentBadSignature, commitmentReparsedProof,
              commitmentReparsedUnsigned) &&
          commitmentReparsedUnsigned == commitmentBaselineUnsigned &&
          !verifyHandoffBoundCandidate(
              commitmentBadSignature, replayedFrozenBeacon, 2),
          "canonical proof with corrupted signature fails authorization");


    // VIN_INITIAL_PARTICIPATION_CONFIGURATION_REGRESSION_V1
    auto verifyInitialParticipationConfiguration = [&](
        const vinparticipation::ReplayState& initial)
    {
        return vinblocksmith::VerifyHandoffBoundAuthorization(
            replayedRootParent, initial,
            replayedRootHistory.Reader(), 12, 3,
            handoffCandidateA, genesis, bootstrap, issuer.GetPubKey(),
            extractedAuthorityPolicy, replayedFrozenBeacon, 2);
    };

    uint256 configurationGenesisRootBefore;
    const bool configurationBaselineReady =
        replayedGenesisState.Commitment(configurationGenesisRootBefore);

    check(handoffCandidatesReady && configurationBaselineReady &&
          verifyInitialParticipationConfiguration(replayedGenesisState),
          "configuration fixture accepts agreed genesis participation state");

    vinparticipation::ReplayState configurationForeignGenesis(
        uint256S("999"), replayedParticipationIssuer.GetPubKey(), 10, 10);

    check(!verifyInitialParticipationConfiguration(configurationForeignGenesis),
          "final authorization rejects foreign participation genesis");

    vinparticipation::ReplayState configurationNullGenesis(
        uint256(), replayedParticipationIssuer.GetPubKey(), 10, 10);

    check(!verifyInitialParticipationConfiguration(configurationNullGenesis),
          "final authorization rejects null participation genesis");

    vinparticipation::ReplayState configurationMissingIssuer(
        genesis, CPubKey(), 10, 10);

    check(!verifyInitialParticipationConfiguration(configurationMissingIssuer),
          "final authorization rejects missing participation issuer");

    const CKey configurationOtherIssuer = TestKey(53);
    vinparticipation::ReplayState configurationWrongIssuer(
        genesis, configurationOtherIssuer.GetPubKey(), 10, 10);

    check(!verifyInitialParticipationConfiguration(configurationWrongIssuer),
          "final authorization rejects issuer inconsistent with signed history");

    vinparticipation::ReplayState configurationZeroWindow(
        genesis, replayedParticipationIssuer.GetPubKey(), 0, 10);

    check(!verifyInitialParticipationConfiguration(configurationZeroWindow),
          "final authorization rejects zero participation evidence window");

    vinparticipation::ReplayState configurationNegativeWindow(
        genesis, replayedParticipationIssuer.GetPubKey(), -1, 10);

    check(!verifyInitialParticipationConfiguration(configurationNegativeWindow),
          "final authorization rejects negative participation evidence window");

    vinparticipation::ReplayState configurationZeroAnchorAge(
        genesis, replayedParticipationIssuer.GetPubKey(), 10, 0);

    check(!verifyInitialParticipationConfiguration(configurationZeroAnchorAge),
          "final authorization rejects zero evidence anchor age");

    vinparticipation::ReplayState configurationNegativeAnchorAge(
        genesis, replayedParticipationIssuer.GetPubKey(), 10, -1);

    check(!verifyInitialParticipationConfiguration(configurationNegativeAnchorAge),
          "final authorization rejects negative evidence anchor age");

    check(replayedFrozenState.Height() == 3 &&
          !verifyInitialParticipationConfiguration(replayedFrozenState),
          "final authorization rejects advanced state supplied as genesis");

    // Structurally valid parameters still change the committed round context.
    vinparticipation::ReplayState configurationDifferentWindow(
        genesis, replayedParticipationIssuer.GetPubKey(), 11, 10);

    check(!verifyInitialParticipationConfiguration(configurationDifferentWindow),
          "different participation configuration cannot reuse original beacon");

    uint256 configurationGenesisRootAfter;

    check(verifyInitialParticipationConfiguration(replayedGenesisState) &&
          replayedGenesisState.Commitment(configurationGenesisRootAfter) &&
          configurationGenesisRootAfter == configurationGenesisRootBefore &&
          replayedGenesisState.Height() == 0 &&
          replayedGenesisState.TipHash() == genesis &&
          replayedFrozenState.Height() == 3,
          "valid configuration succeeds after failures with input states unchanged");

    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

        }
    ECC_Stop();
    return checks == 182 && failures == 0 ? 0 : 1;
}
