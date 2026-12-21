package bls12381

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func mulVectorPoint(t testing.TB, k string) *Point {
	t.Helper()
	for _, m := range loadVectors(t).Mul {
		if m.K == k {
			return pt(t, m.Point)
		}
	}
	t.Fatalf("no mul vector for k=%s", k)
	return nil
}

func TestCurveConstants(t *testing.T) {
	v := loadVectors(t)
	require.Equal(t, v.Q, Q.String())
	require.Equal(t, v.Jubjub.A, A.String())
	require.Equal(t, v.Jubjub.D, D.String())
	require.Equal(t, v.Jubjub.SubOrder, SubOrder.String())
	require.Equal(t, v.Jubjub.Order, Order.String())
	require.Equal(t, new(big.Int).Mul(big.NewInt(8), SubOrder), Order)
	requireSamePoint(t, pt(t, v.Jubjub.Base8), B8)
}

func TestBase8(t *testing.T) {
	v := loadVectors(t)
	require.True(t, B8.InCurve())
	require.True(t, B8.InSubGroup())

	// SubOrder is prime, so B8 (not the identity) has exactly order SubOrder.
	require.True(t, SubOrder.ProbablyPrime(32))
	identity := NewPoint()
	requireSamePoint(t, identity, NewPoint().Mul(SubOrder, B8))
	require.NotEqual(t, 0, B8.Y.Cmp(identity.Y))
	requireSamePoint(t, identity, NewPoint().Mul(Order, B8))

	// B8 is 8 times the generator.
	requireSamePoint(t, B8, NewPoint().Mul(big.NewInt(8), pt(t, v.Jubjub.Generator)))
}

func TestMulVectors(t *testing.T) {
	v := loadVectors(t)
	require.Len(t, v.Mul, 10)
	for _, tc := range v.Mul {
		got := NewPoint().Mul(bi(t, tc.K), B8)
		requireSamePoint(t, pt(t, tc.Point), got)
		require.True(t, got.InCurve(), "k=%s", tc.K)
		require.Equal(t, unhex32(t, tc.Packed), got.Compress(), "k=%s", tc.Packed)
	}
}

func TestMulSetsReceiverAndKeepsOperand(t *testing.T) {
	q := NewPoint().Set(B8)
	p := NewPoint()
	res := p.Mul(big.NewInt(2), q)
	require.Same(t, p, res)
	requireSamePoint(t, mulVectorPoint(t, "2"), p)
	requireSamePoint(t, B8, q)

	// The receiver may be the operand.
	q.Mul(big.NewInt(2), q)
	requireSamePoint(t, mulVectorPoint(t, "2"), q)
}

func TestMulNegativeScalar(t *testing.T) {
	neg := NewPoint().Mul(big.NewInt(-3), B8)
	sum := add(neg, mulVectorPoint(t, "3"))
	requireSamePoint(t, NewPoint(), sum)
}

func TestAddVectors(t *testing.T) {
	v := loadVectors(t)
	require.Len(t, v.Add, 2)
	for _, tc := range v.Add {
		sum := add(pt(t, tc.A), pt(t, tc.B))
		requireSamePoint(t, pt(t, tc.Sum), sum)
		require.True(t, sum.InCurve())
	}
}

func TestInCurve(t *testing.T) {
	require.True(t, NewPoint().InCurve(), "identity")
	require.False(t, (&Point{X: big.NewInt(1), Y: big.NewInt(1)}).InCurve())
	// Coordinates must be canonical.
	require.False(t, (&Point{X: new(big.Int).Set(Q), Y: big.NewInt(1)}).InCurve())
	require.False(t, (&Point{X: big.NewInt(0), Y: new(big.Int).Add(Q, big.NewInt(1))}).InCurve())
	require.False(t, (&Point{X: big.NewInt(-0), Y: big.NewInt(-1)}).InCurve())
}

func TestInSubGroup(t *testing.T) {
	require.True(t, NewPoint().InSubGroup(), "identity")
	// (0, -1) is on the curve and has order 2, so it is outside the subgroup.
	order2 := &Point{X: big.NewInt(0), Y: new(big.Int).Sub(Q, big.NewInt(1))}
	require.True(t, order2.InCurve())
	require.False(t, order2.InSubGroup())
	// Off-curve points are never in the subgroup.
	require.False(t, (&Point{X: big.NewInt(1), Y: big.NewInt(1)}).InSubGroup())
}

func TestCompressDecompressVectors(t *testing.T) {
	v := loadVectors(t)
	sawLargeY := false
	for _, tc := range v.Mul {
		want := pt(t, tc.Point)
		packed := unhex32(t, tc.Packed)

		got, err := NewPoint().Decompress(packed)
		require.NoError(t, err, "k=%s", tc.K)
		requireSamePoint(t, want, got)
		require.Equal(t, packed, got.Compress())

		sign, y := UnpackSignY(packed)
		require.Equal(t, PointCoordSign(want.X), sign)
		require.Equal(t, want.Y.String(), y.String())
		require.Equal(t, packed, PackSignY(sign, y))

		if want.Y.BitLen() == 255 {
			sawLargeY = true
		}
	}
	// Q is 255 bits, so y can use bit 254. Make sure the vectors cover it.
	require.True(t, sawLargeY, "no mul vector has a 255-bit y")
}

func TestCompressLargeY(t *testing.T) {
	// y >= 2^254 sets the bit just below the sign bit and must survive.
	y := new(big.Int).Sub(Q, big.NewInt(1)) // Q-1, 255 bits
	require.Equal(t, 255, y.BitLen())
	for _, sign := range []bool{false, true} {
		buf := PackSignY(sign, y)
		require.Equal(t, sign, buf[31]&0x80 != 0)
		gotSign, gotY := UnpackSignY(buf)
		require.Equal(t, sign, gotSign)
		require.Equal(t, y.String(), gotY.String())
	}
}

func TestPointCoordSign(t *testing.T) {
	half := new(big.Int).Rsh(Q, 1) // (Q-1)/2
	require.False(t, PointCoordSign(big.NewInt(0)))
	require.False(t, PointCoordSign(half))
	require.True(t, PointCoordSign(new(big.Int).Add(half, big.NewInt(1))))
	require.True(t, PointCoordSign(new(big.Int).Sub(Q, big.NewInt(1))))
}

func TestDecompressRejectsInvalid(t *testing.T) {
	// y >= Q.
	_, err := PointFromSignAndY(false, new(big.Int).Set(Q))
	require.ErrorIs(t, err, errYNotInField)
	_, err = PointFromSignAndY(false, new(big.Int).Add(Q, big.NewInt(5)))
	require.ErrorIs(t, err, errYNotInField)
	_, err = PointFromSignAndY(false, big.NewInt(-1))
	require.ErrorIs(t, err, errYNotInField)

	// The same through the compressed form: 2^255-1 with the sign bit cleared
	// is >= Q.
	var buf [32]byte
	for i := range buf {
		buf[i] = 0xff
	}
	_, err = NewPoint().Decompress(buf)
	require.ErrorIs(t, err, errYNotInField)

	// A y for which x^2 is not a quadratic residue. Find the smallest one.
	var bad *big.Int
	for y := int64(2); y < 100; y++ {
		if _, yErr := PointFromSignAndY(false, big.NewInt(y)); yErr != nil {
			require.ErrorIs(t, yErr, errXNotSquare)
			bad = big.NewInt(y)
			break
		}
	}
	require.NotNil(t, bad, "expected a y with no curve point")
	_, err = PointFromSignAndY(true, bad)
	require.ErrorIs(t, err, errXNotSquare)
	_, err = NewPoint().Decompress(PackSignY(false, bad))
	require.ErrorIs(t, err, errXNotSquare)

	// A failed Decompress leaves the receiver untouched.
	p := NewPoint().Set(B8)
	_, err = p.Decompress(PackSignY(false, bad))
	require.Error(t, err)
	requireSamePoint(t, B8, p)

	// x == 0 has a single encoding: sign bit clear.
	got, err := PointFromSignAndY(false, big.NewInt(1))
	require.NoError(t, err)
	requireSamePoint(t, NewPoint(), got)
	_, err = PointFromSignAndY(true, big.NewInt(1))
	require.ErrorIs(t, err, errXSignZero)
}

func TestPointFromSignAndYRoundTrip(t *testing.T) {
	p := NewPoint().Mul(big.NewInt(123456789), B8)
	got, err := PointFromSignAndY(PointCoordSign(p.X), p.Y)
	require.NoError(t, err)
	requireSamePoint(t, p, got)

	// The other sign gives the negated x.
	neg, err := PointFromSignAndY(!PointCoordSign(p.X), p.Y)
	require.NoError(t, err)
	require.Equal(t, new(big.Int).Sub(Q, p.X).String(), neg.X.String())
	require.True(t, neg.InCurve())
}
