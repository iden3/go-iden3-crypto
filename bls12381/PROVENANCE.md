# Provenance of the BLS12-381 Poseidon constants

`poseidon_constants.go` is generated, not hand-written. Do not edit it.

- Source: https://github.com/mdehoog/poseidon, `constants/bls12_381.go`
- Pinned commit: `ba6c393a580244523ff5738c05a522b9d464c64a`
- Raw URL: `https://raw.githubusercontent.com/mdehoog/poseidon/ba6c393a580244523ff5738c05a522b9d464c64a/constants/bls12_381.go`
- sha256 of the source file: `5209db6e25af4e4b4906adf5edcb41479b219bcf2f37bfe539c8886c9d607a16`
- Licence: Apache-2.0. This repository is dual MIT / Apache-2.0, so including
  Apache-2.0 material is compatible.

This is the same pinned source, and the same sha256, that
`iden3/circuits@feat/bls12381` vendored at
`scripts/vendor/poseidon-constants/bls12_381.go`, which is what makes the two
implementations agree by construction rather than by coincidence.

## Transform applied

The upstream file is `package constants` with a `func init()` that calls
`register(&Strings{...})`. The transform keeps the literal verbatim and only
rewraps it:

1. Take the lines between `register(&Strings{` and its closing `})`.
2. Remove exactly one leading tab from each (the upstream literal is nested one
   level deeper, inside `func init()`).
3. Emit them as `var cs = constantsStr{ ... }` in `package bls12381`.

No value is altered, reordered or reformatted. Upstream's `Strings` struct and
this package's `constantsStr` have the same fields (`F`, `C`, `S`, `M`, `P`) and
both parse the values as base 16, so the literal transfers unchanged.

## How this table is verified

`F` is asserted at init to equal the BLS12-381 scalar-field modulus, so the
table can never be paired with the wrong field. Beyond that, the table is not
trusted on provenance alone: `poseidon_test.go` recomputes every digest in
`testdata/circuits_vectors.json` - 48 plain vectors, plus initial-state and
multi-output vectors - which were produced by `iden3/circuits@feat/bls12381`'s
own host implementation (circomlibjs's Poseidon with this field's constants),
the same code its circom circuits are tested against.
