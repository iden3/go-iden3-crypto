package bls12381

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEddsaVectors(t *testing.T) {
	v := loadVectors(t)
	require.Len(t, v.Eddsa, 4)
	for _, key := range v.Eddsa {
		prvBytes, err := hex.DecodeString(key.Prv)
		require.NoError(t, err)
		var prv PrivateKey
		copy(prv[:], prvBytes)

		pub := prv.Public()
		requireSamePoint(t, pt(t, key.Pub), pub.Point())
		require.Equal(t, unhex32(t, key.PubPacked), [32]byte(pub.Compress()))
		require.Equal(t, key.PubPacked, pub.String())

		require.Len(t, key.Sigs, 5)
		for _, tc := range key.Sigs {
			msg := bi(t, tc.Msg)
			sig, err := prv.SignPoseidon(msg)
			require.NoError(t, err, "key %s msg %s", key.Prv, tc.Msg)
			requireSamePoint(t, pt(t, tc.R8), sig.R8)
			require.Equal(t, tc.S, sig.S.String())
			require.Equal(t, tc.Packed, sig.Compress().String())
			require.NoError(t, pub.VerifyPoseidon(msg, sig))

			// Verify the signature as circuits produced it, from its compressed form.
			var comp SignatureComp
			packed, err := hex.DecodeString(tc.Packed)
			require.NoError(t, err)
			copy(comp[:], packed)
			dec, err := comp.Decompress()
			require.NoError(t, err)
			requireSamePoint(t, pt(t, tc.R8), dec.R8)
			require.Equal(t, tc.S, dec.S.String())
			require.NoError(t, pub.VerifyPoseidon(msg, dec))
		}
	}
}

func TestEddsaSignVerifyRoundTrip(t *testing.T) {
	for i := 0; i < 10; i++ {
		prv, err := NewRandPrivKey()
		require.NoError(t, err)
		pub := prv.Public()
		require.True(t, pub.Point().InSubGroup())

		msg := big.NewInt(int64(1000 + i))
		sig, err := prv.SignPoseidon(msg)
		require.NoError(t, err)
		require.True(t, sig.R8.InSubGroup())
		require.Equal(t, -1, sig.S.Cmp(SubOrder))
		require.NoError(t, pub.VerifyPoseidon(msg, sig))
	}
}

func TestEddsaSignatureIsDeterministic(t *testing.T) {
	prv, err := NewRandPrivKey()
	require.NoError(t, err)
	msg := big.NewInt(42)
	s1, err := prv.SignPoseidon(msg)
	require.NoError(t, err)
	s2, err := prv.SignPoseidon(msg)
	require.NoError(t, err)
	require.Equal(t, s1.Compress(), s2.Compress())
}

func TestEddsaVerifyFailures(t *testing.T) {
	prv, err := NewRandPrivKey()
	require.NoError(t, err)
	pub := prv.Public()
	msg := big.NewInt(1234)
	sig, err := prv.SignPoseidon(msg)
	require.NoError(t, err)
	require.NoError(t, pub.VerifyPoseidon(msg, sig))

	t.Run("tampered message", func(t *testing.T) {
		require.ErrorIs(t, pub.VerifyPoseidon(big.NewInt(1235), sig), ErrVerifyPoseidonFailed)
	})

	t.Run("tampered S", func(t *testing.T) {
		bad := &Signature{R8: sig.R8, S: new(big.Int).Add(sig.S, big.NewInt(1))}
		bad.S.Mod(bad.S, SubOrder)
		require.ErrorIs(t, pub.VerifyPoseidon(msg, bad), ErrVerifyPoseidonFailed)
	})

	t.Run("tampered R8", func(t *testing.T) {
		bad := &Signature{R8: NewPoint().Mul(big.NewInt(2), sig.R8), S: sig.S}
		require.ErrorIs(t, pub.VerifyPoseidon(msg, bad), ErrVerifyPoseidonFailed)
	})

	t.Run("S >= SubOrder", func(t *testing.T) {
		// S + SubOrder satisfies the verification equation, because the
		// points have order SubOrder, so only the range check rejects it.
		bad := &Signature{R8: sig.R8, S: new(big.Int).Add(sig.S, SubOrder)}
		require.ErrorIs(t, pub.VerifyPoseidon(msg, bad), ErrVerifyPoseidonFailed)
		bad.S = new(big.Int).Set(SubOrder)
		require.ErrorIs(t, pub.VerifyPoseidon(msg, bad), ErrVerifyPoseidonFailed)
		bad.S = new(big.Int).Sub(sig.S, SubOrder)
		require.ErrorIs(t, pub.VerifyPoseidon(msg, bad), ErrVerifyPoseidonFailed)
	})

	t.Run("different key", func(t *testing.T) {
		other, err := NewRandPrivKey()
		require.NoError(t, err)
		require.ErrorIs(t, other.Public().VerifyPoseidon(msg, sig), ErrVerifyPoseidonFailed)
	})

	t.Run("R8 or key not in the curve", func(t *testing.T) {
		off := &Point{X: big.NewInt(1), Y: big.NewInt(1)}
		require.ErrorIs(t, pub.VerifyPoseidon(msg, &Signature{R8: off, S: sig.S}), ErrVerifyPoseidonFailed)
		offPub := PublicKey(*off)
		require.ErrorIs(t, offPub.VerifyPoseidon(msg, sig), ErrVerifyPoseidonFailed)
	})

	t.Run("malformed input", func(t *testing.T) {
		require.ErrorIs(t, pub.VerifyPoseidon(msg, nil), ErrVerifyPoseidonFailed)
		require.ErrorIs(t, pub.VerifyPoseidon(msg, &Signature{}), ErrVerifyPoseidonFailed)
		require.ErrorIs(t, pub.VerifyPoseidon(Q, sig), ErrVerifyPoseidonFailed)
		require.ErrorIs(t, pub.VerifyPoseidon(nil, sig), ErrVerifyPoseidonFailed)
	})
}

func TestEddsaSignRejectsMessageOutsideField(t *testing.T) {
	prv, err := NewRandPrivKey()
	require.NoError(t, err)
	_, err = prv.SignPoseidon(new(big.Int).Set(Q))
	require.Error(t, err)
	_, err = prv.SignPoseidon(big.NewInt(-1))
	require.Error(t, err)
	_, err = prv.SignPoseidon(new(big.Int).Sub(Q, big.NewInt(1)))
	require.NoError(t, err)
}

func TestEddsaPublicKeyEncodings(t *testing.T) {
	prv, err := NewRandPrivKey()
	require.NoError(t, err)
	pub := prv.Public()
	comp := pub.Compress()

	txt, err := pub.MarshalText()
	require.NoError(t, err)
	require.Equal(t, pub.String(), string(txt))
	var pub2 PublicKey
	require.NoError(t, pub2.UnmarshalText(txt))
	requireSamePoint(t, pub.Point(), pub2.Point())

	dec, err := comp.Decompress()
	require.NoError(t, err)
	requireSamePoint(t, pub.Point(), dec.Point())

	var compTxt PublicKeyComp
	txt, err = comp.MarshalText()
	require.NoError(t, err)
	require.NoError(t, compTxt.UnmarshalText(txt))
	require.Equal(t, comp, compTxt)
	require.Equal(t, comp.String(), string(txt))

	require.Error(t, pub2.UnmarshalText([]byte("abcd")), "wrong length")

	// A compressed key with y >= Q is rejected.
	bad := PublicKeyComp{}
	for i := range bad {
		bad[i] = 0xff
	}
	_, err = bad.Decompress()
	require.Error(t, err)
}

func TestEddsaSQL(t *testing.T) {
	prv, err := NewRandPrivKey()
	require.NoError(t, err)
	pub := prv.Public()
	sig, err := prv.SignPoseidon(big.NewInt(7))
	require.NoError(t, err)

	val, err := pub.Value()
	require.NoError(t, err)
	var pub2 PublicKey
	require.NoError(t, pub2.Scan(val))
	requireSamePoint(t, pub.Point(), pub2.Point())

	var pubComp PublicKeyComp
	require.NoError(t, pubComp.Scan(val))
	require.Equal(t, pub.Compress(), pubComp)
	v2, err := pubComp.Value()
	require.NoError(t, err)
	require.Equal(t, val, v2)

	sval, err := sig.Value()
	require.NoError(t, err)
	var sig2 Signature
	require.NoError(t, sig2.Scan(sval))
	requireSamePoint(t, sig.R8, sig2.R8)
	require.Equal(t, sig.S.String(), sig2.S.String())

	var sigComp SignatureComp
	require.NoError(t, sigComp.Scan(sval))
	require.Equal(t, sig.Compress(), sigComp)
	sv2, err := sigComp.Value()
	require.NoError(t, err)
	require.Equal(t, sval, sv2)

	var sigCompTxt SignatureComp
	txt, err := sigComp.MarshalText()
	require.NoError(t, err)
	require.NoError(t, sigCompTxt.UnmarshalText(txt))
	require.Equal(t, sigComp, sigCompTxt)
	require.Equal(t, sigComp.String(), string(txt))

	require.Error(t, pub2.Scan("not bytes"))
	require.Error(t, pub2.Scan([]byte{1}))
	require.Error(t, pubComp.Scan([]byte{1}))
	require.Error(t, sig2.Scan([]byte{1}))
	require.Error(t, sigComp.Scan([]byte{1}))
}

func BenchmarkSignPoseidon(b *testing.B) {
	prv, _ := NewRandPrivKey()
	msg := big.NewInt(1234)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := prv.SignPoseidon(msg); err != nil {
			b.Fatal(err)
		}
	}
}
