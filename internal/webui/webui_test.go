package webui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSPAFallback(t *testing.T) {
	if _, err := fs.Stat(dist, "dist/index.html"); err != nil {
		t.Skip("web UI not built")
	}
	h := Handler()
	for path, want := range map[string]int{
		"/":                         200,
		"/configs/dev/app.yaml":     200, // client route with a dot
		"/collections/prod/a.b.c":   200,
		"/assets/missing-abc123.js": 404,
		"/missing.ico":              404,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: got %d want %d", path, rec.Code, want)
		}
	}
}
