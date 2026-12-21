# testdata/circuits_vectors.json

Reference vectors generated from `iden3/circuits@feat/bls12381`, by running that
repo's own host implementation (`test/host/{poseidon,babyjub,eddsa,jubjub}.js`,
which are circomlibjs vendored and parameterized by curve). They are the
contract this package must satisfy: the circuits repo tests its circom circuits
against the same host code.

Regenerate with `gen_vectors.js` from a checkout of that branch:

    cd /path/to/circuits && npm ci && node gen_vectors.js > circuits_vectors.json

Contents:
- `q`                 BLS12-381 scalar field modulus
- `poseidon`          48 digests: for n = 1..16, the inputs [1..n], n zeros, n copies of q-1
- `poseidonState`     digests with a non-zero initial state
- `poseidonMultiOut`  multi-output digests (nOut > 1)
- `jubjub`            a, d, generator, Base8, order, subOrder
- `mul`               Base8 * k for 10 scalars, with the circomlib-packed point
- `add`               point additions
- `eddsa`             4 keys x 5 messages: public key, R8, S, packed signature
