package shamir

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"
)

func TestField(t *testing.T) {
	// FIPS-197 examples: {57}·{83} = {c1}, {53} and {ca} are inverses.
	if mul(0x57, 0x83) != 0xc1 || mul(0x53, 0xca) != 0x01 {
		t.Fatal("multiplication does not match FIPS-197")
	}
	for a := 1; a < 256; a++ {
		if mul(byte(a), inv(byte(a))) != 1 {
			t.Fatalf("inv(%#x) is wrong", a)
		}
		for b := 0; b < 256; b++ {
			if mul(byte(a), byte(b)) != mul(byte(b), byte(a)) {
				t.Fatalf("mul is not commutative at %#x,%#x", a, b)
			}
		}
	}
}

// subsets calls f with every subset of size k of 0..n-1.
func subsets(n, k int, f func([]int)) {
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			f(append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
}

func TestEveryKSubset(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {5, 5}} {
		k, n := kn[0], kn[1]
		shares, err := Split(secret, k, n)
		if err != nil {
			t.Fatal(err)
		}
		for size := 2; size <= n; size++ {
			subsets(n, size, func(idx []int) {
				var pick []Share
				for _, i := range idx {
					pick = append(pick, shares[i])
				}
				got, err := Combine(pick)
				if err != nil {
					t.Fatalf("%dof%d %v: %v", k, n, idx, err)
				}
				if ok := bytes.Equal(got, secret); ok != (size >= k) {
					t.Fatalf("%dof%d with shares %v: rebuilt=%v", k, n, idx, ok)
				}
			})
		}
	}
}

func TestSplitArgs(t *testing.T) {
	for _, c := range []struct{ k, n int }{{1, 3}, {3, 2}, {2, 256}, {0, 0}} {
		if _, err := Split([]byte("x"), c.k, c.n); err == nil {
			t.Errorf("Split k=%d n=%d accepted", c.k, c.n)
		}
	}
	if _, err := Split(nil, 2, 3); err == nil {
		t.Error("empty secret accepted")
	}
	s, _ := Split([]byte("secret"), 2, 3)
	if _, err := Combine([]Share{s[0], s[0]}); err == nil {
		t.Error("duplicate share accepted")
	}
	if _, err := Combine([]Share{s[0], {X: 9, Y: []byte("x")}}); err == nil {
		t.Error("shares of different lengths accepted")
	}
}

func TestShareText(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	var dashed string
	for try := 0; try < 200 && dashed == ""; try++ { // make sure a '-' inside the base64 is handled
		shares, err := SplitKey(key, "0a1b2c3d", 3, 5)
		if err != nil {
			t.Fatal(err)
		}
		var parsed []KeyShare
		for _, s := range shares {
			txt := s.Encode()
			if !strings.HasPrefix(txt, "ceci-share-v1-0a1b2c3d-3of5-") {
				t.Fatalf("format: %s", txt)
			}
			if strings.Count(txt, "-") > 7 {
				dashed = txt
			}
			p, err := Parse("  " + txt + "\n")
			if err != nil {
				t.Fatalf("parse %s: %v", txt, err)
			}
			parsed = append(parsed, p)
		}
		got, id, err := CombineKey(parsed[2:])
		if err != nil || id != "0a1b2c3d" || !bytes.Equal(got, key) {
			t.Fatalf("combine: %v %s", err, id)
		}
	}
	if dashed == "" {
		t.Fatal("never saw a share with '-' in its value")
	}

	// Any single changed character is caught by the checksum or the layout,
	// or is harmless (upper-case hex in the checksum reads the same).
	orig, _ := Parse(dashed)
	alphabet := "0123456789abcdefABCDEF-_xyz"
	for i := range dashed {
		for _, c := range alphabet {
			if byte(c) == dashed[i] {
				continue
			}
			typo := dashed[:i] + string(c) + dashed[i+1:]
			if p, err := Parse(typo); err == nil && p.Encode() != orig.Encode() {
				t.Fatalf("typo at %d (%q) not detected: %s", i, c, typo)
			}
		}
	}
	if _, err := Parse(dashed[:len(dashed)-1] + "0"); !errors.Is(err, ErrChecksum) && dashed[len(dashed)-1] != '0' {
		t.Fatalf("checksum: %v", err)
	}
}

func TestCombineKeyRefusals(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	a, _ := SplitKey(key, "aaaaaaaa", 2, 3)
	b, _ := SplitKey(key, "bbbbbbbb", 2, 3)
	c, _ := SplitKey(key, "aaaaaaaa", 3, 3)
	cases := map[string][]KeyShare{
		"none":            nil,
		"too few":         {c[0], c[1]},
		"different keys":  {a[0], b[1]},
		"different split": {a[0], c[1], c[2]},
		"duplicate":       {a[0], a[0]},
	}
	for name, s := range cases {
		if _, _, err := CombineKey(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, bad := range []string{
		"", "hello", "ceci-share-v1-", "ceci-share-v2-aaaaaaaa-2of3-1-AAAA-00000000",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	// Well-formed checksum but bad fields.
	for _, body := range []string{
		"ceci-share-v1-AAAAAAAA-2of3-1-AAAA", "ceci-share-v1-aaaaaaaa-1of3-1-AAAA",
		"ceci-share-v1-aaaaaaaa-2of3-4-AAAA", "ceci-share-v1-aaaaaaaa-2of3-0-AAAA",
		"ceci-share-v1-aaaaaaaa-2of3-1-", "ceci-share-v1-aaaaaaaa-2of3-1-A",
	} {
		if _, err := Parse(withCRC(body)); err == nil {
			t.Errorf("Parse(%q) accepted", body)
		}
	}
}

func withCRC(body string) string {
	return fmt.Sprintf("%s-%08x", body, crc32.ChecksumIEEE([]byte(body)))
}
