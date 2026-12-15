package shamir

import (
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"regexp"
	"strconv"
	"strings"
)

// Text form of one share of a CECI master key (RFC-005 section 10.3):
//
//	ceci-share-v1-<kekid>-<k>of<n>-<x>-<base64url(y)>-<crc32>
//
// kekid is the master key's public fingerprint (crypto.Keyring.ID), so shares
// of different keys are not mixed and the rebuilt key can be checked. crc32
// (IEEE, 8 hex digits) covers everything before it and catches typos when a
// share is typed in from paper. base64url may contain '-', so the fields are
// read from the left and the checksum from the right.
const prefix = "ceci-share-v1-"

var (
	kekIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)
	kofnRe  = regexp.MustCompile(`^([0-9]{1,3})of([0-9]{1,3})$`)
)

// KeyShare is a parsed share of a master key.
type KeyShare struct {
	KEKID     string
	Threshold int
	Total     int
	Share
}

// Encode returns the text form of s.
func (s KeyShare) Encode() string {
	body := fmt.Sprintf("%s%s-%dof%d-%d-%s", prefix, s.KEKID, s.Threshold, s.Total, s.X,
		base64.RawURLEncoding.EncodeToString(s.Y))
	return fmt.Sprintf("%s-%08x", body, crc32.ChecksumIEEE([]byte(body)))
}

// ErrChecksum means the share was mistyped or damaged.
var ErrChecksum = errors.New("checksum mismatch: the share is mistyped or damaged")

// Parse reads the text form of a share. Surrounding space is ignored.
func Parse(text string) (KeyShare, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, prefix) {
		return KeyShare{}, errors.New("not a CECI key share (it must start with " + prefix + ")")
	}
	dash := strings.LastIndexByte(text, '-')
	body, sum := text[:dash], text[dash+1:]
	want, err := strconv.ParseUint(sum, 16, 32)
	if err != nil || len(sum) != 8 {
		return KeyShare{}, errors.New("the share does not end with an 8-digit checksum")
	}
	if crc32.ChecksumIEEE([]byte(body)) != uint32(want) {
		return KeyShare{}, ErrChecksum
	}
	f := strings.SplitN(strings.TrimPrefix(body, prefix), "-", 4)
	if len(f) != 4 {
		return KeyShare{}, errors.New("malformed share")
	}
	var s KeyShare
	if !kekIDRe.MatchString(f[0]) {
		return KeyShare{}, errors.New("malformed key id in the share")
	}
	s.KEKID = f[0]
	m := kofnRe.FindStringSubmatch(f[1])
	if m == nil {
		return KeyShare{}, errors.New("malformed <k>of<n> in the share")
	}
	s.Threshold, _ = strconv.Atoi(m[1])
	s.Total, _ = strconv.Atoi(m[2])
	x, err := strconv.Atoi(f[2])
	if s.Threshold < 2 || s.Total < s.Threshold || s.Total > 255 || err != nil || x < 1 || x > s.Total {
		return KeyShare{}, errors.New("share numbers out of range")
	}
	s.X = byte(x)
	if s.Y, err = base64.RawURLEncoding.DecodeString(f[3]); err != nil || len(s.Y) == 0 {
		return KeyShare{}, errors.New("malformed share value")
	}
	return s, nil
}

// SplitKey splits a master key into total shares, any threshold of which
// rebuild it. kekID is the key's fingerprint.
func SplitKey(key []byte, kekID string, threshold, total int) ([]KeyShare, error) {
	if !kekIDRe.MatchString(kekID) {
		return nil, errors.New("shamir: key id must be 8 hex digits")
	}
	parts, err := Split(key, threshold, total)
	if err != nil {
		return nil, err
	}
	out := make([]KeyShare, len(parts))
	for i, p := range parts {
		out[i] = KeyShare{KEKID: kekID, Threshold: threshold, Total: total, Share: p}
	}
	return out, nil
}

// CombineKey rebuilds a key from shares of one split. It refuses shares of
// different keys or splits, duplicates, and fewer shares than the threshold.
// The caller must still check the result against the key id (shares of two
// splits of the same key with the same k and n cannot be told apart here).
func CombineKey(shares []KeyShare) (key []byte, kekID string, err error) {
	if len(shares) == 0 {
		return nil, "", errors.New("no shares")
	}
	first := shares[0]
	parts := make([]Share, 0, len(shares))
	for _, s := range shares {
		if s.KEKID != first.KEKID {
			return nil, "", fmt.Errorf("the shares belong to different keys (%s and %s)", first.KEKID, s.KEKID)
		}
		if s.Threshold != first.Threshold || s.Total != first.Total {
			return nil, "", fmt.Errorf("the shares come from different splits (%dof%d and %dof%d)",
				first.Threshold, first.Total, s.Threshold, s.Total)
		}
		parts = append(parts, s.Share)
	}
	if len(parts) < first.Threshold {
		return nil, "", fmt.Errorf("%d shares given, %d are needed", len(parts), first.Threshold)
	}
	key, err = Combine(parts)
	return key, first.KEKID, err
}
