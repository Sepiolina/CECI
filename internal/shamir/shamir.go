// Package shamir splits a secret into n shares so that any k of them rebuild
// it and fewer reveal nothing (Shamir's secret sharing over GF(2^8)).
//
// CECI uses it only offline, for cold backup copies of the master key
// (RFC-005 section 10.3, decision C13). It is never part of starting CECI.
package shamir

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Share is one point of the polynomials: X in 1..255, Y has the secret's length.
type Share struct {
	X byte
	Y []byte
}

// GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1 (0x11b). Multiplication is
// done bit by bit without branches on secret data or lookup tables indexed by
// it, so timing does not depend on the key.
func mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= a & -(b & 1)                 // add a when the low bit of b is set
		a = (a << 1) ^ (0x1b & -(a >> 7)) // a *= x, reduced
		b >>= 1
	}
	return p
}

// inv returns a^-1 as a^254 (a^255 = 1 for a != 0). Only used on share x
// values, which are public.
func inv(a byte) byte {
	r := byte(1)
	for i := 0; i < 254; i++ {
		r = mul(r, a)
	}
	return r
}

// Split returns n shares of secret, any k of which rebuild it.
func Split(secret []byte, k, n int) ([]Share, error) {
	return split(rand.Reader, secret, k, n)
}

func split(rnd io.Reader, secret []byte, k, n int) ([]Share, error) {
	switch {
	case len(secret) == 0:
		return nil, errors.New("shamir: empty secret")
	case k < 2:
		return nil, errors.New("shamir: the threshold must be at least 2")
	case n < k:
		return nil, errors.New("shamir: there must be at least as many shares as the threshold")
	case n > 255:
		return nil, errors.New("shamir: at most 255 shares")
	}
	shares := make([]Share, n)
	for i := range shares {
		shares[i] = Share{X: byte(i + 1), Y: make([]byte, len(secret))}
	}
	coef := make([]byte, k) // coef[0] is the secret byte, the rest random
	defer clear(coef)
	for b, s := range secret {
		coef[0] = s
		if _, err := io.ReadFull(rnd, coef[1:]); err != nil {
			return nil, fmt.Errorf("shamir: random: %w", err)
		}
		for i := range shares {
			// Horner: y = ((c[k-1]·x + c[k-2])·x + …)·x + c[0]
			x, y := shares[i].X, byte(0)
			for j := k - 1; j >= 0; j-- {
				y = mul(y, x) ^ coef[j]
			}
			shares[i].Y[b] = y
		}
	}
	return shares, nil
}

// Combine rebuilds the secret from at least the threshold number of shares
// (Lagrange interpolation at x = 0). With fewer shares, or shares of different
// splits, it returns a wrong value: the caller must check the result.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("shamir: at least 2 shares are needed")
	}
	size := len(shares[0].Y)
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.X == 0 {
			return nil, errors.New("shamir: share number 0 is invalid")
		}
		if seen[s.X] {
			return nil, fmt.Errorf("shamir: share %d is given twice", s.X)
		}
		seen[s.X] = true
		if len(s.Y) != size || size == 0 {
			return nil, errors.New("shamir: the shares have different lengths")
		}
	}
	// Lagrange basis at 0: l_i = Π_{j≠i} x_j / (x_j - x_i); subtraction is XOR.
	basis := make([]byte, len(shares))
	for i, si := range shares {
		num, den := byte(1), byte(1)
		for j, sj := range shares {
			if i != j {
				num = mul(num, sj.X)
				den = mul(den, sj.X^si.X)
			}
		}
		basis[i] = mul(num, inv(den))
	}
	out := make([]byte, size)
	for b := range out {
		var v byte
		for i, s := range shares {
			v ^= mul(s.Y[b], basis[i])
		}
		out[b] = v
	}
	return out, nil
}
