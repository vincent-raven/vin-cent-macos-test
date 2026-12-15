#include "vinreward.h"
#include "key.h"
#include "random.h"
#include "script/standard.h"
#include <iostream>
#include <stdexcept>

static int checks = 0;
static void Check(bool ok, const char* message)
{
    if (!ok) throw std::runtime_error(message);
    ++checks;
    std::cout << "PASS: " << message << std::endl;
}

int main()
{
    RandomInit();
    ECC_Start();
    int result = 0;
    {
        ECCVerifyHandle verify;
        try {
            CKey issuer, otherIssuer, firstWallet, secondWallet;
            issuer.MakeNewKey(true);
            otherIssuer.MakeNewKey(true);
            firstWallet.MakeNewKey(true);
            secondWallet.MakeNewKey(true);
            const uint256 genesis = uint256S("01");
            const CScript first = GetScriptForDestination(
                firstWallet.GetPubKey().GetID());
            const CScript second = GetScriptForDestination(
                secondWallet.GetPubKey().GetID());

            vinreward::Record initial;
            initial.genesis = genesis;
            initial.account = 100;
            initial.sequence = 2;
            initial.effectiveHeight = 1;
            initial.destination = first;
            Check(vinreward::Sign(initial, issuer) &&
                  vinreward::Verify(initial, genesis, issuer.GetPubKey()),
                  "trusted issuer authenticates the account reward address");
            Check(!vinreward::Verify(
                      initial, uint256S("02"), issuer.GetPubKey()),
                  "wrong-chain reward authorization is rejected");
            Check(!vinreward::Verify(
                      initial, genesis, otherIssuer.GetPubKey()),
                  "wrong issuer cannot authorize the destination");

            auto altered = initial;
            altered.destination = second;
            Check(!vinreward::Verify(
                      altered, genesis, issuer.GetPubKey()),
                  "changing the payout address invalidates its authorization");

            std::vector<unsigned char> bytes;
            CScript script;
            vinreward::Record decoded;
            Check(vinreward::Encode(initial, bytes) &&
                  vinreward::Decode(bytes, decoded) &&
                  vinreward::MakeScript(initial, script) &&
                  vinreward::ParseScript(script, decoded) &&
                  vinreward::Verify(decoded, genesis, issuer.GetPubKey()) &&
                  decoded.destination == first,
                  "canonical record and script preserve the receiving destination");

            auto wrongVersion = bytes;
            wrongVersion[4] = 2;
            auto truncated = bytes;
            truncated.pop_back();
            auto trailing = bytes;
            trailing.push_back(0);
            CScript trailingOpcode = script;
            trailingOpcode << OP_0;
            CScript noncanonical;
            noncanonical << OP_RETURN;
            noncanonical.push_back(OP_PUSHDATA2);
            noncanonical.push_back(bytes.size() & 255);
            noncanonical.push_back((bytes.size() >> 8) & 255);
            noncanonical.insert(noncanonical.end(), bytes.begin(), bytes.end());
            Check(!vinreward::Decode(wrongVersion, decoded) &&
                  !vinreward::Decode(truncated, decoded) &&
                  !vinreward::Decode(trailing, decoded) &&
                  !vinreward::ParseScript(trailingOpcode, decoded) &&
                  !vinreward::ParseScript(noncanonical, decoded),
                  "unsupported and noncanonical record encodings are rejected");

            vinreward::State state(genesis, issuer.GetPubKey());
            CScript output;
            Check(state.Apply({initial}) && state.Apply({initial}) &&
                  state.Accounts() == 1 &&
                  !state.At(100, 0, output) &&
                  state.At(100, 1000000, output) && output == first,
                  "one persistent account destination survives identical replay");

            auto older = initial;
            older.sequence = 1;
            if (!vinreward::Sign(older, issuer))
                throw std::runtime_error("older fixture signing failed");
            Check(!state.Apply({older}) &&
                  state.At(100, 1, output) && output == first,
                  "older signed sequence cannot roll back the account destination");

            auto conflicting = initial;
            conflicting.destination = second;
            if (!vinreward::Sign(conflicting, issuer))
                throw std::runtime_error("conflict fixture signing failed");
            Check(!state.Apply({conflicting}) &&
                  state.At(100, 1, output) && output == first,
                  "conflicting destination at the same sequence is rejected");

            auto future = initial;
            future.sequence = 3;
            future.effectiveHeight = 10;
            future.destination = second;
            if (!vinreward::Sign(future, issuer))
                throw std::runtime_error("future fixture signing failed");
            Check(state.Apply({future}) &&
                  state.At(100, 9, output) && output == first &&
                  state.At(100, 10, output) && output == second,
                  "authorized update changes the address only at its effective height");

            auto disabled = future;
            disabled.sequence = 4;
            disabled.effectiveHeight = 12;
            disabled.enabled = false;
            if (!vinreward::Sign(disabled, issuer))
                throw std::runtime_error("disable fixture signing failed");
            output = first;
            Check(state.Apply({disabled}) &&
                  !state.At(100, 12, output) && output == first &&
                  !state.At(100, 1000000, output),
                  "disabled destination does not fall back to an older address");

            vinreward::State original(genesis, issuer.GetPubKey());
            if (!original.Apply({initial}))
                throw std::runtime_error("branch fixture setup failed");
            auto branch = original;
            auto forged = disabled;
            if (!vinreward::Sign(forged, otherIssuer))
                throw std::runtime_error("forgery fixture signing failed");
            bool atomic = !branch.Apply({future, forged}) &&
                          branch.At(100, 10, output) && output == first;
            bool independent = branch.Apply({future}) &&
                               branch.At(100, 10, output) && output == second &&
                               original.At(100, 10, output) && output == first;
            Check(atomic && independent,
                  "failed batches are atomic and branch copies remain independent");
        } catch (const std::exception& error) {
            std::cout << "FAIL: " << error.what() << std::endl;
            result = 1;
        }
    }
    ECC_Stop();
    std::cout << "CHECKS: " << checks << std::endl;
    std::cout << "FAILURES: " << result << std::endl;
    return result;
}
