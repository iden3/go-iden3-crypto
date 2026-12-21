// Package bls12381 provides the primitives that iden3 circuits use over the
// BLS12-381 scalar field: the Poseidon hash, the Jubjub twisted Edwards curve
// and EdDSA-Poseidon signatures on it.
//
// It is the counterpart of packages poseidon and babyjub, which work over
// BN254. The API mirrors them, so code ported from BN254 mostly changes the
// import path. Digests, points, compressed encodings and signatures are
// identical to those produced by iden3/circuits at the feat/bls12381 branch;
// testdata/circuits_vectors.json holds vectors generated from that code.
//
// Field arithmetic is the generated package bls12381/field, built the same way
// as this module's ff package for BN254. The curve arithmetic is ported from
// package babyjub. The Poseidon constants are vendored; see PROVENANCE.md.
package bls12381
