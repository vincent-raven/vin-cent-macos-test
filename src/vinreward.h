#ifndef VINCENT_VINREWARD_H
#define VINCENT_VINREWARD_H

#include "pubkey.h"
#include "script/script.h"
#include "uint256.h"
#include <cstdint>
#include <map>
#include <vector>

class CKey;

namespace vinreward {

// Account-level destination; contains no node identity or private key.
// Current prototype authenticates records with the configured QP issuer.
struct Record {
    uint256 genesis;
    uint64_t account = 0;
    uint64_t sequence = 0;
    bool enabled = true;
    int64_t effectiveHeight = 0;
    CScript destination;
    std::vector<unsigned char> signature;
};

uint256 Digest(const Record&);
bool Sign(Record&, const CKey&);
bool Verify(const Record&, const uint256&, const CPubKey&);
bool Encode(const Record&, std::vector<unsigned char>&);
bool Decode(const std::vector<unsigned char>&, Record&);
bool MakeScript(const Record&, CScript&);
bool ParseScript(const CScript&, Record&);

class State {
public:
    State(const uint256& genesis, const CPubKey& issuer);
    // Atomic batch application; identical latest records are idempotent.
    bool Apply(const std::vector<Record>&);
    // Highest activated sequence controls the destination.
    // Disabled updates never fall back to an older address.
    // Failure leaves output unchanged.
    bool At(uint64_t account, int64_t height, CScript& output) const;
    size_t Accounts() const { return records.size(); }
private:
    uint256 genesis;
    CPubKey issuer;
    std::map<uint64_t, std::vector<Record>> records;
};

}
#endif
