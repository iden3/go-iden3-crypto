# Provenance of this field package

Generated, not hand-written. Do not edit any file here.

Produced by `goff`, the same generator that produced this repository's `ff`
(BN254 Fr) and `ffg` (Goldilocks) packages, so the API matches theirs
(`Element`, `NewElement()`, `SetBigInt`, `ToBigIntRegular`, `Mul`, `Square`,
`Inverse`, `Sqrt`, `Legendre`, `LexicographicallyLargest`, ...).

    go install github.com/consensys/goff@v0.4.1
    goff -m 52435875175126190479447740508185965837690552500527637822603658699938581184513 \
         -o bls12381/field -p field -e Element

`asmfmt` (github.com/klauspost/asmfmt/cmd/asmfmt) must be on PATH; goff uses it
to format the generated amd64 assembly.

The modulus is the BLS12-381 scalar field order r:

    0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
    52435875175126190479447740508185965837690552500527637822603658699938581184513

Licence: Apache-2.0 (ConsenSys). This repository is dual MIT / Apache-2.0.

The generated `element_test.go` is kept and runs as part of `go test ./...`; it
is goff's own property-based test suite for the field arithmetic.
