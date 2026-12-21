package bls12381

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/iden3/go-iden3-crypto/v2/bls12381/field"
)

// constantsStr is the Poseidon constants table as base-16 strings. F is the
// modulus of the field the table was generated for.
type constantsStr struct {
	F string
	C [][]string
	S [][]string
	M [][][]string
	P [][][]string
}

// constants is constantsStr parsed into field elements.
type constants struct {
	c [][]field.Element
	s [][]field.Element
	m [][][]field.Element
	p [][][]field.Element
}

var c *constants

func init() {
	f, ok := new(big.Int).SetString(cs.F, 16)
	if !ok || f.Cmp(field.Modulus()) != 0 {
		panic(fmt.Errorf("poseidon constants are for field %s, not the BLS12-381 scalar field", cs.F))
	}

	c = &constants{
		c: parseVec2(cs.C),
		s: parseVec2(cs.S),
		m: make([][][]field.Element, len(cs.M)),
		p: make([][][]field.Element, len(cs.P)),
	}
	for i := range cs.M {
		c.m[i] = parseVec2(cs.M[i])
	}
	for i := range cs.P {
		c.p[i] = parseVec2(cs.P[i])
	}

	if len(c.c) != len(nRoundsP) || len(c.s) != len(nRoundsP) || len(c.m) != len(nRoundsP) || len(c.p) != len(nRoundsP) {
		panic(errors.New("poseidon constants have an unexpected number of widths"))
	}
	// S[t-2] holds 2t-1 values per partial round.
	for i, rp := range nRoundsP {
		if t := i + 2; len(c.s[i]) != (2*t-1)*rp {
			panic(fmt.Errorf("poseidon constants S for t=%d have %d values, want %d", t, len(c.s[i]), (2*t-1)*rp))
		}
	}
}

func parseElement(s string) field.Element {
	b, ok := new(big.Int).SetString(s, 16)
	if !ok || b.Cmp(field.Modulus()) >= 0 {
		panic(fmt.Errorf("error parsing constants"))
	}
	var e field.Element
	e.SetBigInt(b)
	return e
}

func parseVec(ss []string) []field.Element {
	es := make([]field.Element, len(ss))
	for i, s := range ss {
		es[i] = parseElement(s)
	}
	return es
}

func parseVec2(sss [][]string) [][]field.Element {
	es := make([][]field.Element, len(sss))
	for i, ss := range sss {
		es[i] = parseVec(ss)
	}
	return es
}
