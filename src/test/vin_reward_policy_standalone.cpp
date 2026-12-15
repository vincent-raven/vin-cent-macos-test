#include "vinreward.h"
#include "core_io.h"
#include "key.h"
#include "policy/policy.h"
#include "random.h"
#include "script/standard.h"
#include "utilstrencodings.h"
#include <fstream>
#include <iostream>
#include <stdexcept>

static int checks = 0;
static void Check(bool ok, const char* label)
{
    if (!ok) throw std::runtime_error(label);
    ++checks;
    std::cout << "PASS: " << label << std::endl;
}
static CMutableTransaction ReadTransaction(const char* path)
{
    std::ifstream file(path);
    std::string hex;
    CMutableTransaction tx;
    if (!(file >> hex) || !DecodeHexTx(tx, hex))
        throw std::runtime_error("Public transaction fixture could not be decoded");
    return tx;
}
static bool Standard(const CMutableTransaction& tx)
{
    std::string reason;
    return IsStandardTx(CTransaction(tx), reason, false);
}
static CMutableTransaction WithData(
    const CMutableTransaction& base, const CScript& script)
{
    CMutableTransaction result = base;
    unsigned replaced = 0;
    for (auto& out : result.vout) {
        if (!out.scriptPubKey.empty() && out.scriptPubKey[0] == OP_RETURN) {
            out.scriptPubKey = script;
            ++replaced;
        }
    }
    if (replaced != 1)
        throw std::runtime_error("Expected one data output in public fixture");
    return result;
}
static CScript Data(const std::vector<unsigned char>& bytes)
{
    return CScript() << OP_RETURN << bytes;
}
int main(int argc, char** argv)
{
    RandomInit();
    ECC_Start();
    int failure = 0;
    {
        ECCVerifyHandle verify;
        try {
            if (argc != 4)
                throw std::runtime_error(
                    "Expected registration, evidence and public-output paths");
            const auto registration = ReadTransaction(argv[1]);
            const auto evidence = ReadTransaction(argv[2]);
            fAcceptDatacarrier = true;
            nMaxDatacarrierBytes = 83;

            CKey issuer, wallet;
            issuer.MakeNewKey(true);
            wallet.MakeNewKey(true);
            vinreward::Record record;
            record.genesis = uint256S("01");
            record.account = 100;
            record.sequence = 1;
            record.effectiveHeight = 1;
            record.destination = GetScriptForDestination(
                wallet.GetPubKey().GetID());
            CScript script;
            std::vector<unsigned char> bytes;
            if (!vinreward::Sign(record, issuer) ||
                !vinreward::Encode(record, bytes) ||
                !vinreward::MakeScript(record, script))
                throw std::runtime_error("Signed reward fixture failed");

            Check(Standard(WithData(evidence, script)),
                  "canonical VINR is standard at the default carrier limit");
            Check(Standard(registration),
                  "existing VINP2 registration remains standard");
            Check(Standard(evidence),
                  "existing VINE participation remains standard");
            Check(Standard(WithData(evidence, Data(
                      std::vector<unsigned char>(80, 'Q')))),
                  "generic eighty-byte payload remains standard");
            Check(!Standard(WithData(evidence, Data(
                      std::vector<unsigned char>(81, 'Q')))),
                  "generic eighty-one-byte payload remains rejected");

            auto wrongVersion = bytes;
            wrongVersion[4] = 2;
            Check(!Standard(WithData(evidence, Data(wrongVersion))),
                  "unsupported VINR version is rejected");
            auto truncated = bytes;
            truncated.pop_back();
            Check(!Standard(WithData(evidence, Data(truncated))),
                  "truncated VINR is rejected");

            CScript noncanonical;
            noncanonical << OP_RETURN;
            noncanonical.push_back(OP_PUSHDATA2);
            noncanonical.push_back(bytes.size() & 255);
            noncanonical.push_back((bytes.size() >> 8) & 255);
            noncanonical.insert(noncanonical.end(), bytes.begin(), bytes.end());
            Check(!Standard(WithData(evidence, noncanonical)),
                  "noncanonical VINR push is rejected");
            CScript trailing = script;
            trailing << OP_0;
            Check(!Standard(WithData(evidence, trailing)),
                  "VINR with a trailing opcode is rejected");
            Check(!Standard(WithData(evidence, Data(
                      std::vector<unsigned char>(220, 'Q')))),
                  "unrecognized oversized payload remains rejected");

            fAcceptDatacarrier = false;
            Check(!Standard(WithData(evidence, script)),
                  "disabled data-carrier policy still rejects VINR");
            fAcceptDatacarrier = true;

            auto forged = record;
            forged.signature.back() ^= 1;
            CScript forgedScript;
            if (!vinreward::MakeScript(forged, forgedScript))
                throw std::runtime_error("Structural forgery fixture failed");
            Check(!vinreward::Verify(
                       forged, record.genesis, issuer.GetPubKey()) &&
                  Standard(WithData(evidence, forgedScript)),
                  "structural relay leaves issuer authentication to block admission");

            // Public carrier samples only; no issuer or wallet keys are saved.
            std::ofstream(std::string(argv[3]) + "/reward.hex")
                << HexStr(bytes) << "\n";
            std::ofstream(std::string(argv[3]) + "/reward-script.hex")
                << HexStr(script) << "\n";
        } catch (const std::exception& error) {
            std::cout << "FAIL: " << error.what() << std::endl;
            failure = 1;
        }
    }
    ECC_Stop();
    std::cout << "CHECKS: " << checks << std::endl;
    std::cout << "FAILURES: " << failure << std::endl;
    return checks == 12 && failure == 0 ? 0 : 1;
}
