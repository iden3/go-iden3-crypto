package bls12381

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFieldIsBLS12381Scalar(t *testing.T) {
	v := loadVectors(t)
	require.Equal(t, v.Q, Q.String())
	f, ok := new(big.Int).SetString(cs.F, 16)
	require.True(t, ok)
	require.Equal(t, 0, f.Cmp(Q))
}

func TestPoseidonVectors(t *testing.T) {
	v := loadVectors(t)
	require.Len(t, v.Poseidon, 48)
	for _, tc := range v.Poseidon {
		h, err := Hash(bis(t, tc.Inputs))
		require.NoError(t, err)
		require.Equal(t, tc.Out, h.String(), "%d inputs %v", len(tc.Inputs), tc.Inputs)
	}
}

func TestPoseidonWithStateVectors(t *testing.T) {
	v := loadVectors(t)
	require.NotEmpty(t, v.PoseidonState)
	for _, tc := range v.PoseidonState {
		h, err := HashWithState(bis(t, tc.Inputs), bi(t, tc.InitState))
		require.NoError(t, err)
		require.Equal(t, tc.Out, h.String(), "inputs %v state %s", tc.Inputs, tc.InitState)
	}
}

func TestPoseidonMultiOutVectors(t *testing.T) {
	v := loadVectors(t)
	require.NotEmpty(t, v.PoseidonMultiOut)
	for _, tc := range v.PoseidonMultiOut {
		hs, err := HashEx(bis(t, tc.Inputs), tc.NOut)
		require.NoError(t, err)
		require.Len(t, hs, tc.NOut)
		for i, h := range hs {
			require.Equal(t, tc.Out[i], h.String(), "inputs %v out %d", tc.Inputs, i)
		}

		// HashWithStateEx with a zero state is HashEx.
		hs2, err := HashWithStateEx(bis(t, tc.Inputs), big.NewInt(0), tc.NOut)
		require.NoError(t, err)
		require.Equal(t, hs, hs2)
	}
}

func TestPoseidonHashIsFirstOutput(t *testing.T) {
	in := []*big.Int{big.NewInt(1), big.NewInt(2)}
	h, err := Hash(in)
	require.NoError(t, err)
	hs, err := HashEx(in, 1)
	require.NoError(t, err)
	require.Equal(t, h, hs[0])
}

func TestPoseidonDoesNotModifyInputs(t *testing.T) {
	in := []*big.Int{big.NewInt(1), big.NewInt(2)}
	st := big.NewInt(3)
	_, err := HashWithState(in, st)
	require.NoError(t, err)
	require.Equal(t, int64(1), in[0].Int64())
	require.Equal(t, int64(2), in[1].Int64())
	require.Equal(t, int64(3), st.Int64())
}

func TestPoseidonInvalidArguments(t *testing.T) {
	one := big.NewInt(1)
	qMinus1 := new(big.Int).Sub(Q, one)

	_, err := Hash(nil)
	require.Error(t, err, "no inputs")

	_, err = Hash(make([]*big.Int, len(nRoundsP)+1))
	require.Error(t, err, "too many inputs")

	_, err = Hash([]*big.Int{Q})
	require.Error(t, err, "input == Q")
	_, err = Hash([]*big.Int{new(big.Int).Add(Q, one)})
	require.Error(t, err, "input > Q")
	_, err = Hash([]*big.Int{big.NewInt(-1)})
	require.Error(t, err, "negative input")
	_, err = Hash([]*big.Int{nil})
	require.Error(t, err, "nil input")
	_, err = Hash([]*big.Int{qMinus1})
	require.NoError(t, err, "Q-1 is the largest valid input")

	_, err = HashWithState([]*big.Int{one}, Q)
	require.Error(t, err, "initState == Q")
	_, err = HashWithState([]*big.Int{one}, nil)
	require.Error(t, err, "nil initState")

	_, err = HashEx([]*big.Int{one}, 0)
	require.Error(t, err, "nOuts < 1")
	_, err = HashEx([]*big.Int{one}, 3)
	require.Error(t, err, "nOuts > t")
	_, err = HashEx([]*big.Int{one}, 2)
	require.NoError(t, err, "nOuts == t")
}

func TestConstantsTableRejectsOutOfRangeValue(t *testing.T) {
	require.Panics(t, func() { parseElement(Q.Text(16)) })
	require.Panics(t, func() { parseElement("not hex") })
	require.NotPanics(t, func() { parseElement("1") })
}

func BenchmarkPoseidon(b *testing.B) {
	in := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Hash(in); err != nil {
			b.Fatal(err)
		}
	}
}
