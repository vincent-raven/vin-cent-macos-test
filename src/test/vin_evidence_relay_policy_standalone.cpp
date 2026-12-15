
#include "chainparams.h"
#include "chainparamsbase.h"
#include "core_io.h"
#include "key.h"
#include "pubkey.h"
#include "random.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/standard.h"
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static CMutableTransaction Load(const std::string& path)
{
    std::ifstream input(path);
    std::string hex;
    CMutableTransaction tx;
    if (!(input >> hex) || !DecodeHexTx(tx, hex))
        throw std::runtime_error("Cannot decode saved funded transaction");
    return tx;
}

static size_t DataIndex(const CMutableTransaction& tx)
{
    size_t found = tx.vout.size();
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const CScript& script = tx.vout[i].scriptPubKey;
        if (!script.empty() && script[0] == OP_RETURN) {
            if (found != tx.vout.size())
                throw std::runtime_error("Expected exactly one data output");
            found = i;
        }
    }
    if (found == tx.vout.size())
        throw std::runtime_error("Missing data output");
    return found;
}

int main(int argc, char** argv)
{
    if (argc != 3) return 2;
    RandomInit();
    ECC_Start();
    int checks = 0;
    int failures = 0;
    {
        ECCVerifyHandle verification;
        try {
            SelectParams(CBaseChainParams::REGTEST);
            fAcceptDatacarrier = true;
            nMaxDatacarrierBytes = 83;
            const auto registration = Load(argv[1]);
            const auto evidence = Load(argv[2]);
            const size_t index = DataIndex(evidence);
            const CScript canonical = evidence.vout[index].scriptPubKey;
            if (canonical.size() != 213)
                throw std::runtime_error("Unexpected canonical evidence size");

            auto check = [&](const CMutableTransaction& tx, bool expected,
                             const char* label) {
                std::string reason;
                const bool actual = IsStandardTx(CTransaction(tx), reason, true);
                ++checks;
                if (actual != expected) {
                    ++failures;
                    std::cout << "FAIL: " << label
                              << " actual=" << actual
                              << " reason=" << reason << "\n";
                } else {
                    std::cout << "PASS: " << label << "\n";
                }
            };
            auto withScript = [&](const CScript& script) {
                CMutableTransaction tx = evidence;
                tx.vout[index].scriptPubKey = script;
                return tx;
            };

            check(evidence, true,
                  "canonical funded VINE is standard at the default limit");
            check(registration, true,
                  "existing funded VINP2 registration remains standard");

            CScript generic;
            generic << OP_RETURN << std::vector<unsigned char>(81, 0);
            check(withScript(generic), false,
                  "generic 81-byte payload remains rejected");
            generic.clear();
            generic << OP_RETURN << std::vector<unsigned char>(80, 0);
            check(withScript(generic), true,
                  "generic 80-byte payload remains standard");

            CScript wrongVersion = canonical;
            wrongVersion[7] = 2;
            check(withScript(wrongVersion), false,
                  "unsupported VINE version is rejected");

            CScript truncated = canonical;
            truncated.pop_back();
            check(withScript(truncated), false,
                  "truncated VINE is rejected");

            CScript noncanonical;
            noncanonical.push_back(OP_RETURN);
            noncanonical.push_back(OP_PUSHDATA2);
            noncanonical.push_back(210);
            noncanonical.push_back(0);
            noncanonical.insert(noncanonical.end(),
                                canonical.begin() + 3, canonical.end());
            check(withScript(noncanonical), false,
                  "noncanonical VINE push is rejected");

            CScript trailing = canonical;
            trailing << OP_0;
            check(withScript(trailing), false,
                  "VINE with a trailing opcode is rejected");

            CScript wrongMagic = canonical;
            wrongMagic[3] ^= 1;
            check(withScript(wrongMagic), false,
                  "unrecognized oversized payload is rejected");

            fAcceptDatacarrier = false;
            check(evidence, false,
                  "disabled data-carrier policy still rejects VINE");
            fAcceptDatacarrier = true;

            if (nMaxDatacarrierBytes != 83)
                throw std::runtime_error("General carrier limit changed");
        } catch (const std::exception& error) {
            ++failures;
            std::cout << "FAIL: " << error.what() << "\n";
        }
    }
    ECC_Stop();
    std::cout << "CHECKS: " << checks << "\n"
              << "FAILURES: " << failures << "\n";
    return failures == 0 && checks == 10 ? 0 : 1;
}
