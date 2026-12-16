//go:build windows

package crypto

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// TestDPAPIRoundTrip runs on the Windows CI runner: both scopes seal and
// open, the master key loads through dpapi:, and a damaged blob is refused.
func TestDPAPIRoundTrip(t *testing.T) {
	key := RandomBytes(KEKSize)
	for _, scope := range []string{DPAPIMachine, DPAPIService} {
		sealed, err := SealDPAPI(EncodeKEK(key), scope)
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := DPAPIScope(sealed); s != scope {
			t.Fatalf("scope %s recorded as %s", scope, s)
		}
		p := filepath.Join(t.TempDir(), "master.dpapi")
		if err := os.WriteFile(p, sealed, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadKEKBytes("dpapi:" + p)
		if err != nil || string(got) != string(key) {
			t.Fatalf("%s: %v", scope, err)
		}
		// Flip one byte inside the blob.
		scopeLen := len(dpapiPrefix) + len(scope) + 1
		_, blob, _ := parseDPAPI(sealed)
		blob[len(blob)/2] ^= 1
		bad := append([]byte(sealed[:scopeLen]), []byte(base64.StdEncoding.EncodeToString(blob))...)
		if _, err := UnsealDPAPI(bad); err == nil {
			t.Fatalf("%s: a damaged blob opened", scope)
		}
	}
}
