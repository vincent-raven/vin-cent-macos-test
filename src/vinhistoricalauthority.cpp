#include "vinhistoricalauthority.h"
#include "vinbeaconhandoffapproval.h"
#include "vinbeaconhandoffwire.h"
#include "vinrecordhistory.h"
#include "chain.h"
#include "consensus/merkle.h"
#include "primitives/block.h"
#include <limits>

namespace vinbeacon {

bool ResolveHistoricalHandoffAuthority(
    const CBlockIndex* acceptedParent,
    const uint256& trustedGenesis,
    const CommitteeEpoch& trustedBootstrap,
    const CPubKey& trustedIssuer,
    const vinparticipation::BlockReader& acceptedReader,
    const HistoricalAuthorityPolicy& policy,
    std::vector<unsigned char>& selectedKey)
{
    selectedKey.clear();

    if (!acceptedParent || !acceptedParent->phashBlock ||
        acceptedParent->nHeight < 0 ||
        acceptedParent->nHeight == std::numeric_limits<int>::max() ||
        trustedGenesis.IsNull() || !trustedIssuer.IsFullyValid() ||
        !acceptedReader || policy.activationHeight <= 1 ||
        policy.activationHeight > std::numeric_limits<int>::max() ||
        policy.successorRetirementHeight <= policy.activationHeight ||
        policy.firstFragmentHeight < 1 ||
        policy.lastFragmentHeight < policy.firstFragmentHeight ||
        policy.lastFragmentHeight >= policy.activationHeight ||
        policy.maxReplayBlocks == 0 ||
        static_cast<uint64_t>(acceptedParent->nHeight) >
            policy.maxReplayBlocks)
        return false;

    const int64_t selectionHeight =
        static_cast<int64_t>(acceptedParent->nHeight) + 1;
    std::vector<CommitteeEpoch> schedule;

    if (selectionHeight < policy.activationHeight) {
        return ReconstructSignedCommitteeHistory(
                   acceptedParent, trustedGenesis, trustedBootstrap,
                   trustedIssuer, acceptedReader,
                   policy.maxReplayBlocks, schedule) &&
               ResolveAuthenticatedCommitteeKey(
                   acceptedParent, trustedGenesis, schedule, selectedKey);
    }

    // No VINK authorization is supported after the handoff.
    for (int64_t height = policy.activationHeight;
         height <= acceptedParent->nHeight; ++height) {
        const CBlockIndex* index =
            acceptedParent->GetAncestor(static_cast<int>(height));
        const CBlockIndex* previousIndex =
            acceptedParent->GetAncestor(static_cast<int>(height - 1));

        if (!index || !previousIndex ||
            !index->phashBlock || !previousIndex->phashBlock ||
            index->nHeight != height || index->pprev != previousIndex)
            return false;

        CBlock block;
        if (!acceptedReader(*index, block) || block.vtx.empty() ||
            block.GetHash() != index->GetBlockHash() ||
            block.hashPrevBlock != previousIndex->GetBlockHash() ||
            BlockMerkleRoot(block) != block.hashMerkleRoot)
            return false;

        for (const auto& transaction : block.vtx) {
            if (!transaction)
                return false;
            for (const auto& output : transaction->vout) {
                const CScript& script = output.scriptPubKey;
                if (script.empty() || script[0] != OP_RETURN)
                    continue;
                auto cursor = script.begin();
                opcodetype opcode;
                std::vector<unsigned char> bytes;
                if (!script.GetOp(cursor, opcode) ||
                    opcode != OP_RETURN ||
                    !script.GetOp(cursor, opcode, bytes))
                    continue;
                if (opcode <= OP_PUSHDATA4 && bytes.size() >= 4 &&
                    bytes[0] == 'V' && bytes[1] == 'I' &&
                    bytes[2] == 'N' && bytes[3] == 'K')
                    return false;
            }
        }
    }

    const CBlockIndex* handoffParent = acceptedParent->GetAncestor(
        static_cast<int>(policy.activationHeight - 1));
    if (!handoffParent)
        return false;

    std::vector<unsigned char> outgoingKey;
    std::vector<unsigned char> certificateBytes;
    HandoffCertificate certificate;

    if (!ReconstructSignedCommitteeHistory(
            handoffParent, trustedGenesis, trustedBootstrap,
            trustedIssuer, acceptedReader,
            policy.maxReplayBlocks, schedule) ||
        !ResolveAuthenticatedCommitteeKey(
            handoffParent, trustedGenesis, schedule, outgoingKey) ||
        !vinfragments::ReadHistoricalRecord(
            handoffParent, trustedGenesis, acceptedReader,
            policy.firstFragmentHeight, policy.lastFragmentHeight,
            policy.maxReplayBlocks, policy.expectedDigest,
            certificateBytes) ||
        !DecodeHandoffCertificate(certificateBytes, certificate) ||
        !VerifyDualApprovedHandoff(
            certificate.record, trustedGenesis, policy.activationHeight,
            outgoingKey, trustedIssuer, certificate.committeeSignature))
        return false;

    if (schedule.empty() ||
        schedule.back().publicKey != outgoingKey ||
        schedule.back().activationHeight >= policy.activationHeight ||
        schedule.back().retirementHeight <= policy.activationHeight)
        return false;

    const CBlockIndex* source = handoffParent->GetAncestor(
        static_cast<int>(policy.lastFragmentHeight));
    if (!source || !source->phashBlock)
        return false;

    schedule.back().retirementHeight = policy.activationHeight;

    CommitteeEpoch successor;
    successor.genesis = trustedGenesis;
    successor.sourceHeight = policy.lastFragmentHeight;
    successor.sourceHash = source->GetBlockHash();
    successor.activationHeight = policy.activationHeight;
    successor.retirementHeight = policy.successorRetirementHeight;
    successor.publicKey = certificate.record.incomingKey;
    schedule.push_back(successor);

    return ResolveAuthenticatedCommitteeKey(
        acceptedParent, trustedGenesis, schedule, selectedKey);
}

}
