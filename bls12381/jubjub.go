package bls12381

import (
	"errors"
	"math/big"

	"github.com/iden3/go-iden3-crypto/v2/bls12381/field"
	"github.com/iden3/go-iden3-crypto/v2/utils"
)

// Q is the modulus of the BLS12-381 scalar field, which is the base field of
// Jubjub and the field Poseidon works in.
var Q *big.Int

// A is one of the Jubjub constants (-1 mod Q).
var A *big.Int

// D is one of the Jubjub constants.
var D *big.Int

// Order of the Jubjub curve.
var Order *big.Int

// SubOrder is the order of the subgroup of the Jubjub curve that contains the
// points that we use.
var SubOrder *big.Int

// B8 is a base point of the subgroup of the curve: 8 times the zkcrypto
// Jubjub FULL_GENERATOR. It is the same point circuits uses as Base8.
var B8 *Point

var (
	aFr, dFr field.Element
	// errors returned when decompressing a point
	errYNotInField  = errors.New("p.y >= Q")
	errDivisionZero = errors.New("division by 0")
	errXNotSquare   = errors.New("x is not a square mod q")
	errXSignZero    = errors.New("x is 0 but the sign bit is set")
)

// init initializes the curve constants and checks that they are consistent.
func init() {
	Q = field.Modulus()
	A = new(big.Int).Sub(Q, big.NewInt(1))
	D, _ = utils.NewIntFromString(
		"19257038036680949359750312669786877991949435402254120286184196891950884077233")
	SubOrder, _ = utils.NewIntFromString(
		"6554484396890773809930967563523245729705921265872317281365359162392183254199")
	Order = new(big.Int).Lsh(SubOrder, 3) //nolint:gomnd

	aFr.SetBigInt(A)
	dFr.SetBigInt(D)

	B8 = NewPoint()
	B8.X, _ = utils.NewIntFromString(
		"28336281903124990867587793011069573392383982287722241916350956173377953689573")
	B8.Y, _ = utils.NewIntFromString(
		"39385640392217313770878525135509063452020585410343666726093009378539878503883")

	// The constants above are the ones circuits uses. Check that they are
	// consistent with each other. The addition formulas are complete only
	// when A is a square and D is not, and every group operation of the
	// package relies on that.
	if aFr.Legendre() != 1 || dFr.Legendre() != -1 {
		panic(errors.New("jubjub: A must be a square and D a non-square"))
	}
	if !B8.InSubGroup() || B8.X.Sign() == 0 {
		panic(errors.New("jubjub: B8 is not a point of order SubOrder"))
	}
}

// Point represents a point of the Jubjub curve.
type Point struct {
	X *big.Int
	Y *big.Int
}

// NewPoint creates a new Point, set to the identity (0, 1).
func NewPoint() *Point {
	return &Point{X: big.NewInt(0), Y: big.NewInt(1)}
}

// Set copies a Point c into the Point p
func (p *Point) Set(c *Point) *Point {
	p.X.Set(c.X)
	p.Y.Set(c.Y)
	return p
}

// pointProjective is a Point in projective coordinates. It is the port of
// babyjub.PointProjective, using the same formulas.
type pointProjective struct {
	X, Y, Z field.Element
}

// projective returns p in projective coordinates. Coordinates are reduced
// mod Q.
func (p *Point) projective() *pointProjective {
	var r pointProjective
	r.X.SetBigInt(p.X)
	r.Y.SetBigInt(p.Y)
	r.Z.SetOne()
	return &r
}

// affine returns the Point of the projective representation.
func (p *pointProjective) affine() *Point {
	if p.Z.IsZero() {
		return &Point{X: big.NewInt(0), Y: big.NewInt(0)}
	}
	var zinv, x, y field.Element
	zinv.Inverse(&p.Z)
	x.Mul(&p.X, &zinv)
	y.Mul(&p.Y, &zinv)
	return &Point{
		X: x.ToBigIntRegular(new(big.Int)),
		Y: y.ToBigIntRegular(new(big.Int)),
	}
}

// add sets p to q + o and returns p. The receiver may be q or o.
func (p *pointProjective) add(q, o *pointProjective) *pointProjective {
	// add-2008-bbjlp
	// https://hyperelliptic.org/EFD/g1p/auto-twisted-projective.html#addition-add-2008-bbjlp
	var a, b, c, d, e, f, g, x1y1, x2y2, x3, y3, z3 field.Element
	a.Mul(&q.Z, &o.Z)
	b.Square(&a)
	c.Mul(&q.X, &o.X)
	d.Mul(&q.Y, &o.Y)
	e.Mul(&dFr, &c)
	e.Mul(&e, &d)
	f.Sub(&b, &e)
	g.Add(&b, &e)
	x1y1.Add(&q.X, &q.Y)
	x2y2.Add(&o.X, &o.Y)
	x3.Mul(&x1y1, &x2y2)
	x3.Sub(&x3, &c)
	x3.Sub(&x3, &d)
	x3.Mul(&x3, &a)
	x3.Mul(&x3, &f)
	c.Mul(&aFr, &c)
	y3.Sub(&d, &c)
	y3.Mul(&y3, &a)
	y3.Mul(&y3, &g)
	z3.Mul(&f, &g)

	p.X, p.Y, p.Z = x3, y3, z3
	return p
}

// add returns a + b.
func add(a, b *Point) *Point {
	var sum pointProjective
	return sum.add(a.projective(), b.projective()).affine()
}

// Mul multiplies the Point q by the scalar s and stores the result in p,
// which is also returned.
//
// This differs from babyjub.Point.Mul, which despite the same doc comment
// leaves its receiver untouched and only returns the result. Code ported from
// babyjub keeps working when it uses the return value, as
// NewPoint().Mul(s, q) does; it changes meaning only if it relied on the
// receiver staying unchanged. Do not pass the same Point as receiver and
// operand unless you want it overwritten.
func (p *Point) Mul(s *big.Int, q *Point) *Point {
	res := pointProjective{Y: field.NewElement(1), Z: field.NewElement(1)}
	exp := q.projective()

	// A negative scalar multiplies the negated point: -(x, y) = (-x, y).
	k := new(big.Int).Abs(s)
	if s.Sign() < 0 {
		exp.X.Neg(&exp.X)
	}

	for i, n := 0, k.BitLen(); i < n; i++ {
		if k.Bit(i) == 1 {
			res.add(&res, exp)
		}
		exp.add(exp, exp)
	}
	r := res.affine()
	p.X, p.Y = r.X, r.Y
	return p
}

// InCurve returns true when the Point p is in the Jubjub curve.
func (p *Point) InCurve() bool {
	if !inField(p.X, p.Y) {
		return false
	}
	// A * x^2 + y^2 = 1 + D * x^2 * y^2
	var x, y, x2, y2, lhs, rhs, one field.Element
	x.SetBigInt(p.X)
	y.SetBigInt(p.Y)
	x2.Square(&x)
	y2.Square(&y)
	lhs.Mul(&aFr, &x2)
	lhs.Add(&lhs, &y2)
	rhs.Mul(&dFr, &x2)
	rhs.Mul(&rhs, &y2)
	rhs.Add(&rhs, one.SetOne())
	return lhs.Equal(&rhs)
}

// InSubGroup returns true when the Point p is in the subgroup of the Jubjub
// curve.
func (p *Point) InSubGroup() bool {
	if !p.InCurve() {
		return false
	}
	res := NewPoint().Mul(SubOrder, p)
	return res.X.Sign() == 0 && res.Y.Cmp(big.NewInt(1)) == 0
}

// PointCoordSign returns the sign of the curve point coordinate.  It returns
// false if the sign is positive (c <= (Q-1)/2) and true if the sign is
// negative.
func PointCoordSign(c *big.Int) bool {
	return c.Cmp(new(big.Int).Rsh(Q, 1)) == 1
}

// PackSignY packs the given sign and the coordinate Y of a point into a 32
// byte array. This method does not check that the values belong to a valid
// Point in the curve.
func PackSignY(sign bool, y *big.Int) [32]byte {
	leBuf := utils.BigIntLEBytes(y)
	if sign {
		leBuf[31] |= 0x80 //nolint:gomnd
	}
	return leBuf
}

// UnpackSignY returns the sign and coordinate Y from a given compressed point.
// This method does not check that the Point belongs to the Jubjub curve,
// thus does not return error in such case. This method is intended to obtain
// the sign and the Y coordinate without checking if the point belongs to the
// curve, if the objective is to uncompress a point, Decompress method should
// be used instead.
func UnpackSignY(leBuf [32]byte) (bool, *big.Int) {
	sign := false
	y := big.NewInt(0)
	if (leBuf[31] & 0x80) != 0x00 { //nolint:gomnd
		sign = true
		leBuf[31] &= 0x7F //nolint:gomnd
	}
	utils.SetBigIntFromLEBytes(y, leBuf[:])
	return sign, y
}

// Compress the point into a 32 byte array that contains the y coordinate in
// little endian and the sign of the x coordinate in the most significant bit
// of the last byte. This is the circomlib packPoint encoding.
func (p *Point) Compress() [32]byte {
	sign := PointCoordSign(p.X)
	return PackSignY(sign, p.Y)
}

// Decompress a compressed Point into p, and also returns the decompressed
// Point.  Returns error if the compressed Point is invalid.
func (p *Point) Decompress(leBuf [32]byte) (*Point, error) {
	sign, y := UnpackSignY(leBuf)
	d, err := PointFromSignAndY(sign, y)
	if err != nil {
		return nil, err
	}
	p.X, p.Y = d.X, d.Y
	return p, nil
}

// PointFromSignAndY returns a Point from a Sign and the Y coordinate. It
// returns an error if y >= Q, or if there is no x such that (x, y) is in the
// curve. These are the cases rejected by circomlib's unpackPoint.
func PointFromSignAndY(sign bool, y *big.Int) (*Point, error) {
	if y.Sign() < 0 || y.Cmp(Q) >= 0 {
		return nil, errYNotInField
	}

	var yf, y2, num, den, x2, x field.Element
	yf.SetBigInt(y)
	y2.Square(&yf)
	num.SetOne()
	num.Sub(&num, &y2) // num = 1 - y^2
	den.Mul(&dFr, &y2)
	den.Sub(&aFr, &den) // den = A - D * y^2
	if den.IsZero() {
		return nil, errDivisionZero
	}
	x2.Div(&num, &den) // x^2 = num / den
	if x.Sqrt(&x2) == nil {
		return nil, errXNotSquare
	}

	xBig := x.ToBigIntRegular(new(big.Int))
	if PointCoordSign(xBig) != sign {
		if xBig.Sign() == 0 {
			// -0 == 0, so this encoding is not the one Compress produces.
			return nil, errXSignZero
		}
		xBig.Sub(Q, xBig)
	}
	return &Point{X: xBig, Y: new(big.Int).Set(y)}, nil
}
