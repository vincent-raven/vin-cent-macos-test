// Public regtest fixture only. Five test shares on a degree-two polynomial.
// Return actual partial signatures reconstructed in every three-share subset.
const assert = require("node:assert/strict");
const { bls12_381: bls } = require("@noble/curves/bls12-381");
const Fr = bls.fields.Fr;
const options = { DST: "VIN_CENT_BLS_TEST_V1_BLS12381G2_XMD:SHA-256_SSWU_RO_" };
const toHex = (bytes) => Buffer.from(bytes).toString("hex");
const ids = [1n, 2n, 3n, 4n, 5n];
const messageHex = process.argv[2];
assert.match(messageHex, /^[a-f0-9]{64}$/);
const message = Buffer.from(messageHex, "hex");
const groupKey = bls.getPublicKey(17n);
const parts = new Map();

for (const i of ids) {
    const share = 17n + 31n * i + 47n * i * i;
    const signature = bls.sign(message, share, options);
    assert(bls.verify(signature, message, bls.getPublicKey(share), options));
    parts.set(i, bls.Signature.fromHex(signature));
}

function reconstruct(subset) {
    let point = bls.G2.ProjectivePoint.ZERO;
    for (const i of subset) {
        let weight = Fr.ONE;
        for (const j of subset) {
            if (i !== j) weight = Fr.mul(weight, Fr.div(Fr.neg(j), Fr.sub(i, j)));
        }
        point = point.add(parts.get(i).multiply(weight));
    }
    return bls.Signature.toHex(point);
}

const triples = [];
for (const i of ids) {
    for (const j of ids.filter((x) => x > i)) {
        for (const k of ids.filter((x) => x > j)) {
            const sig = reconstruct([i, j, k]);
            assert(bls.verify(sig, message, groupKey, options));
            triples.push({ signers: [i,j,k].map(Number), signature: sig });
        }
    }
}
assert.equal(triples.length, 10);
assert.equal(new Set(triples.map((entry) => entry.signature)).size, 1);
const insufficient = reconstruct([1n, 2n]);
assert.equal(bls.verify(insufficient, message, groupKey, options), false);
const wrongKey = toHex(bls.sign(message, 29n, options));
process.stdout.write(JSON.stringify({ key: toHex(groupKey), triples, insufficient, wrongKey }));
