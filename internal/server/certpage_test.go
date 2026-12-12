package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestCertPaging: GET /v1/certs pages with limit/cursor/sort; without them
// the answer is unchanged (RFC-005 section 9.4, PR 9).
func TestCertPaging(t *testing.T) {
	c, _, _ := setupFull(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "web", "bindings": []map[string]string{{"role": "service", "scope": "proj/default/**"}}})
	for i := 0; i < 9; i++ {
		ttl := fmt.Sprintf("%dd", 30+i*7%40)
		c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": fmt.Sprintf("cert-%d", 8-i), "profile": "client", "service": "web", "ttl": ttl})
	}
	ids := func(b []byte) []string {
		var l []map[string]any
		if err := json.Unmarshal(b, &l); err != nil {
			t.Fatalf("not an array: %s", b)
		}
		out := []string{}
		for _, x := range l {
			out = append(out, x["name"].(string))
		}
		return out
	}
	code, hdr, b := c.do("GET", "/v1/certs", nil, nil)
	if code != 200 || hdr.Get("X-Next-Cursor") != "" || hdr.Values("X-Next-Cursor") != nil {
		t.Fatalf("unpaged: %d %v", code, hdr)
	}
	full := ids(b)
	walk := func(q string) []string {
		t.Helper()
		var out []string
		cur := ""
		for i := 0; i < 50; i++ {
			code, hdr, b := c.do("GET", "/v1/certs?limit=2"+q+"&cursor="+cur, nil, nil)
			if code != 200 {
				t.Fatalf("page: %d %s", code, b)
			}
			page := ids(b)
			if len(page) > 2 {
				t.Fatal("page too long")
			}
			out = append(out, page...)
			if cur = hdr.Get("X-Next-Cursor"); cur == "" {
				return out
			}
			if len(page) != 2 {
				t.Fatal("a short page before the last")
			}
		}
		t.Fatal("paging does not end")
		return nil
	}
	if got := walk(""); strings.Join(got, ",") != strings.Join(full, ",") {
		t.Fatalf("paged %v\nunpaged %v", got, full)
	}
	byName := walk("&sort=name")
	for i := 1; i < len(byName); i++ {
		if byName[i-1] > byName[i] {
			t.Fatalf("sort=name: %v", byName)
		}
	}
	if len(byName) != len(full) {
		t.Fatal("sort=name lost certificates")
	}
	// Filters still apply, and pages stay full.
	if got := walk("&status=ok&source=issued"); len(got) == 0 || len(got) > len(full) {
		t.Fatalf("filtered: %v", got)
	}
	_, hdr, _ = c.do("GET", "/v1/certs?limit=2", nil, nil)
	cur := hdr.Get("X-Next-Cursor")
	for _, bad := range []string{"limit=0x", "limit=501", "sort=size", "cursor=!!", "sort=name&cursor=" + cur} {
		c.must(400, "GET", "/v1/certs?"+bad, nil)
	}
	// A caller sees only what it may read, in full pages.
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "other", "bindings": []map[string]string{{"role": "service", "scope": "proj/other/**"}}})
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "other-1", "profile": "client", "service": "other"})
	viewer := serviceClient(t, c, "v", "viewer", "proj/default/**")
	code, _, b = viewer.do("GET", "/v1/certs?limit=500", nil, nil)
	if code != 200 || strings.Contains(string(b), "other-1") {
		t.Fatalf("viewer: %d %s", code, b)
	}
	_, _, unpaged := viewer.do("GET", "/v1/certs", nil, nil)
	if strings.Join(ids(b), ",") != strings.Join(ids(unpaged), ",") {
		t.Fatal("paged and unpaged differ for a viewer")
	}
}
