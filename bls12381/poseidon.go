package bls12381

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/iden3/go-iden3-crypto/v2/bls12381/field"
)

// nRoundsF is the number of full rounds, from the Poseidon paper.
const nRoundsF = 8

// nRoundsP is the number of partial rounds for each state width t = 2..17.
var nRoundsP = []int{56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68}

// exp5 performs x^5 in the field.
// https://eprint.iacr.org/2019/458.pdf page 8
func exp5(a *field.Element) {
	var a4 field.Element
	a4.Square(a)
	a4.Square(&a4)
	a.Mul(a, &a4)
}

// exp5state performs exp5 for the whole state.
func exp5state(state []field.Element) {
	for i := range state {
		exp5(&state[i])
	}
}

// ark computes Add-Round Key, from the paper https://eprint.iacr.org/2019/458.pdf
func ark(state, c []field.Element, it int) {
	for i := range state {
		state[i].Add(&state[i], &c[it+i])
	}
}

// mix returns [[matrix]] * [vector].
func mix(state []field.Element, m [][]field.Element) []field.Element {
	var mul field.Element
	newState := make([]field.Element, len(state))
	for i := range state {
		for j := range state {
			mul.Mul(&m[j][i], &state[j])
			newState[i].Add(&newState[i], &mul)
		}
	}
	return newState
}

// inField returns true when every value is in [0, Q).
func inField(vs ...*big.Int) bool {
	for _, v := range vs {
		if v == nil || v.Sign() < 0 || v.Cmp(Q) >= 0 {
			return false
		}
	}
	return true
}

// HashWithState computes the Poseidon hash for the given inputs and initState.
func HashWithState(inpBI []*big.Int, initState *big.Int) (*big.Int, error) {
	res, err := HashWithStateEx(inpBI, initState, 1)
	if err != nil {
		return nil, err
	}
	return res[0], nil
}

// HashWithStateEx computes the Poseidon permutation for the given inputs and
// initState, and returns the first nOuts elements of the final state.
func HashWithStateEx(inpBI []*big.Int, initState *big.Int, nOuts int) ([]*big.Int, error) {
	t := len(inpBI) + 1
	if len(inpBI) == 0 || len(inpBI) > len(nRoundsP) {
		return nil, fmt.Errorf("invalid inputs length %d, max %d", len(inpBI), len(nRoundsP))
	}
	if !inField(inpBI...) {
		return nil, errors.New("inputs values not inside Finite Field")
	}
	if nOuts < 1 || nOuts > t {
		return nil, fmt.Errorf("invalid nOuts %d, min 1, max %d", nOuts, t)
	}
	if !inField(initState) {
		return nil, errors.New("initState values not inside Finite Field")
	}

	rF := nRoundsF
	rP := nRoundsP[t-2]
	C := c.c[t-2]
	S := c.s[t-2]
	M := c.m[t-2]
	P := c.p[t-2]

	state := make([]field.Element, t)
	state[0].SetBigInt(initState)
	for i, v := range inpBI {
		state[i+1].SetBigInt(v)
	}

	ark(state, C, 0)

	for i := 0; i < rF/2-1; i++ {
		exp5state(state)
		ark(state, C, (i+1)*t)
		state = mix(state, M)
	}
	exp5state(state)
	ark(state, C, (rF/2)*t)
	state = mix(state, P)

	var mul field.Element
	for i := 0; i < rP; i++ {
		exp5(&state[0])
		state[0].Add(&state[0], &C[(rF/2+1)*t+i])

		var newState0 field.Element
		for j := range state {
			mul.Mul(&S[(t*2-1)*i+j], &state[j])
			newState0.Add(&newState0, &mul)
		}

		for k := 1; k < t; k++ {
			mul.Mul(&state[0], &S[(t*2-1)*i+t+k-1])
			state[k].Add(&state[k], &mul)
		}
		state[0] = newState0
	}

	for i := 0; i < rF/2-1; i++ {
		exp5state(state)
		ark(state, C, (rF/2+1)*t+rP+i*t)
		state = mix(state, M)
	}
	exp5state(state)
	state = mix(state, M)

	r := make([]*big.Int, nOuts)
	for i := range r {
		r[i] = state[i].ToBigIntRegular(new(big.Int))
	}
	return r, nil
}

// Hash computes the Poseidon hash for the given inputs.
func Hash(inpBI []*big.Int) (*big.Int, error) {
	return HashWithState(inpBI, big.NewInt(0))
}

// HashEx computes the Poseidon hash for the given inputs and returns
// the first nOuts outputs that include intermediate states.
func HashEx(inpBI []*big.Int, nOuts int) ([]*big.Int, error) {
	return HashWithStateEx(inpBI, big.NewInt(0), nOuts)
}
