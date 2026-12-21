# go-iden3-crypto [![Go Report Card](https://goreportcard.com/badge/github.com/iden3/go-iden3-crypto)](https://goreportcard.com/report/github.com/iden3/go-iden3-crypto) [![Test Status](https://github.com/iden3/go-iden3-crypto/workflows/Test/badge.svg)](https://github.com/iden3/go-iden3-crypto/actions?query=workflow%3ATest) [![Lint Status](https://github.com/iden3/go-iden3-crypto/workflows/Lint/badge.svg)](https://github.com/iden3/go-iden3-crypto/actions?query=workflow%3ALint) [![GoDoc](https://godoc.org/github.com/iden3/go-iden3-crypto?status.svg)](https://godoc.org/github.com/iden3/go-iden3-crypto)

Go implementation of some cryptographic primitives (that fit inside the SNARK field) used in iden3:
* BabyJubJub curve arithmetics & EdDSA on it
* Jubjub curve arithmetics & EdDSA on it (BLS12-381)
* Goldilocks curve arithmetics
* Poseidon hash for BN254
* Poseidon hash for BLS12-381
* Poseidon hash for Goldilocks
* MIMC7
* Pedersen

## BLS12-381

The `bls12381` package holds Poseidon over the BLS12-381 scalar field, the
Jubjub twisted Edwards curve over that field, and EdDSA-Poseidon on Jubjub. It
mirrors the API of `poseidon` and `babyjub`, so code moves between the two
curves by changing the import.

Poseidon is the same construction used for BN254, with the constants for this
field.

The field arithmetic in `bls12381/field` is generated, as `ff` and `ffg` are.
`bls12381/field/PROVENANCE.md` and `bls12381/PROVENANCE.md` record how that
package and the Poseidon constants were produced.

## Contributing

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as below, without any additional terms or conditions.

## License

&copy; 2023 0kims Association

This project is licensed under either of

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) ([`LICENSE-APACHE`](LICENSE-APACHE))
- [MIT license](https://opensource.org/licenses/MIT) ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
