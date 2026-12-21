package bls12381

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// vectors mirrors testdata/circuits_vectors.json, which is generated from the
// host code of iden3/circuits@feat/bls12381.
type vectors struct {
	Q        string `json:"q"`
	Poseidon []struct {
		Inputs []string `json:"inputs"`
		Out    string   `json:"out"`
	} `json:"poseidon"`
	PoseidonState []struct {
		Inputs    []string `json:"inputs"`
		InitState string   `json:"initState"`
		Out       string   `json:"out"`
	} `json:"poseidonState"`
	PoseidonMultiOut []struct {
		Inputs []string `json:"inputs"`
		NOut   int      `json:"nOut"`
		Out    []string `json:"out"`
	} `json:"poseidonMultiOut"`
	Jubjub struct {
		A         string   `json:"a"`
		D         string   `json:"d"`
		Generator []string `json:"generator"`
		Base8     []string `json:"base8"`
		Order     string   `json:"order"`
		SubOrder  string   `json:"subOrder"`
	} `json:"jubjub"`
	Mul []struct {
		K      string   `json:"k"`
		Point  []string `json:"point"`
		Packed string   `json:"packed"`
	} `json:"mul"`
	Add []struct {
		A   []string `json:"a"`
		B   []string `json:"b"`
		Sum []string `json:"sum"`
	} `json:"add"`
	Eddsa []struct {
		Prv       string   `json:"prv"`
		Pub       []string `json:"pub"`
		PubPacked string   `json:"pubPacked"`
		Sigs      []struct {
			Msg    string   `json:"msg"`
			R8     []string `json:"R8"`
			S      string   `json:"S"`
			Packed string   `json:"packed"`
		} `json:"sigs"`
	} `json:"eddsa"`
}

func loadVectors(t testing.TB) *vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/circuits_vectors.json")
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(raw, &v))
	return &v
}

func bi(t testing.TB, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	require.True(t, ok, "bad decimal %q", s)
	return v
}

func bis(t testing.TB, ss []string) []*big.Int {
	t.Helper()
	out := make([]*big.Int, len(ss))
	for i, s := range ss {
		out[i] = bi(t, s)
	}
	return out
}

func pt(t testing.TB, xy []string) *Point {
	t.Helper()
	require.Len(t, xy, 2)
	return &Point{X: bi(t, xy[0]), Y: bi(t, xy[1])}
}

func unhex32(t testing.TB, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	require.Len(t, b, 32)
	var out [32]byte
	copy(out[:], b)
	return out
}

func requireSamePoint(t testing.TB, want, got *Point) {
	t.Helper()
	require.Equal(t, want.X.String(), got.X.String(), "x")
	require.Equal(t, want.Y.String(), got.Y.String(), "y")
}
