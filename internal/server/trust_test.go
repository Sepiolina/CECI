package server

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"ceci/internal/pki"
	"ceci/internal/store"
	"ceci/internal/trust"
)

// ---- SSE client ----

type tEvent struct{ id, event, data string }

type tstream struct {
	t      *testing.T
	resp   *http.Response
	events chan tEvent
}

func openStream(t *testing.T, c *client, path string, hdr map[string]string) (*tstream, int) {
	t.Helper()
	req, _ := http.NewRequest("GET", c.base+path, nil)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, resp.StatusCode
	}
	s := &tstream{t: t, resp: resp, events: make(chan tEvent, 1000)}
	go func() {
		defer close(s.events)
		sc := bufio.NewScanner(resp.Body)
		var ev tEvent
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if ev.event != "" {
					s.events <- ev
				}
				ev = tEvent{}
			case strings.HasPrefix(line, "id: "):
				ev.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				ev.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[6:]
			}
		}
	}()
	t.Cleanup(func() { resp.Body.Close() })
	return s, 200
}

// next returns the next event that is not a ping-like "ready".
func (s *tstream) next(skipReady bool) tEvent {
	s.t.Helper()
	for {
		select {
		case ev, ok := <-s.events:
			if !ok {
				s.t.Fatal("stream closed")
			}
			if skipReady && ev.event == "ready" {
				continue
			}
			return ev
		case <-time.After(5 * time.Second):
			s.t.Fatal("no event within 5s")
		}
	}
}

func (s *tstream) close() { s.resp.Body.Close() }

func issueClient(t *testing.T, c *client, name, service string) *x509.Certificate {
	t.Helper()
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": name, "profile": "client", "service": service})
	code, _, b := c.do("GET", "/v1/certs/"+name+"/pem", nil, nil)
	if code != 200 {
		t.Fatalf("pem: %d", code)
	}
	blk, _ := pem.Decode(b)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func currentIntermediate(t *testing.T, c *client) *x509.Certificate {
	t.Helper()
	code, _, b := c.do("GET", "/pki/chain.pem", nil, nil)
	if code != 200 {
		t.Fatalf("chain: %d", code)
	}
	blk, _ := pem.Decode(b)
	ic, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return ic
}

func fetchCRL(t *testing.T, c *client, path string) (*x509.RevocationList, int) {
	t.Helper()
	code, _, b := c.do("GET", path, nil, nil)
	if code != 200 {
		return nil, code
	}
	blk, _ := pem.Decode(b)
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crl, code
}

func crlHas(crl *x509.RevocationList, leaf *x509.Certificate) bool {
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return true
		}
	}
	return false
}

// ---- per-issuer CRLs (RFC-005 7.4, C10) ----

func TestPerIssuerCRLs(t *testing.T) {
	c, a, env := setupFull(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "svc1",
		"bindings": []map[string]string{{"role": "service", "scope": "env/dev/**"}}})
	inter1 := currentIntermediate(t, c)
	leafA := issueClient(t, c, "a", "svc1")
	c.must(200, "POST", "/v1/pki/rotate-intermediate", nil)
	inter2 := currentIntermediate(t, c)
	if inter1.Equal(inter2) {
		t.Fatal("rotation did not change the intermediate")
	}
	leafB := issueClient(t, c, "b", "svc1")
	if leafB.CheckSignatureFrom(inter2) != nil {
		t.Fatal("b not signed by the new intermediate")
	}
	c.must(200, "POST", "/v1/certs/a/revoke", map[string]any{"reason": "key compromise"})
	c.must(200, "POST", "/v1/certs/b/revoke", map[string]any{"reason": "superseded"})

	// A legacy row (issuer unknown) stays on /pki/crl.pem.
	var legacySerial = "abcdef0123"
	a.Store.W.Exec("INSERT INTO cert_serials(serial, not_after, revoked_at, created_at, issuer_fp) VALUES(?,?,?,?, '')",
		legacySerial, store.Now()+3600_000, store.Now(), store.Now())
	env.certs.EnsureCA(context.Background()) // reload, clears the CRL cache

	kid1, kid2 := pki.IssuerKID(inter1), pki.IssuerKID(inter2)
	crl1, _ := fetchCRL(t, c, "/pki/crl/"+kid1+".pem")
	if err := crl1.CheckSignatureFrom(inter1); err != nil {
		t.Fatalf("old intermediate's CRL: %v", err)
	}
	if !crlHas(crl1, leafA) || crlHas(crl1, leafB) {
		t.Fatal("old intermediate's CRL must list exactly what it issued")
	}
	crl2, _ := fetchCRL(t, c, "/pki/crl/"+kid2+".pem")
	if err := crl2.CheckSignatureFrom(inter2); err != nil || !crlHas(crl2, leafB) || crlHas(crl2, leafA) || len(crl2.RevokedCertificateEntries) != 1 {
		t.Fatalf("new intermediate's CRL: %v %d", err, len(crl2.RevokedCertificateEntries))
	}
	legacy, _ := fetchCRL(t, c, "/pki/crl.pem")
	if err := legacy.CheckSignatureFrom(inter2); err != nil {
		t.Fatal(err)
	}
	if !crlHas(legacy, leafB) || crlHas(legacy, leafA) || len(legacy.RevokedCertificateEntries) != 2 {
		t.Fatalf("/pki/crl.pem: current issuer's serials plus legacy rows only (%d entries)", len(legacy.RevokedCertificateEntries))
	}
	// A revoked certificate from the old intermediate verifies against it with
	// Go's RFC 5280 machinery only through its own CRL.
	if err := leafA.CheckSignatureFrom(inter1); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/pki/crl/0000000000000000.pem", "/pki/crl/" + kid1, "/pki/crl/" + strings.ToUpper(kid1) + ".pem", "/pki/crl/..%2Fca.pem"} {
		if _, code := fetchCRL(t, c, p); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
	// The mTLS deny-list still covers everything.
	var n int
	a.Store.R.QueryRow("SELECT COUNT(*) FROM cert_serials WHERE revoked_at IS NOT NULL").Scan(&n)
	if n != 3 {
		t.Fatalf("revoked serials: %d", n)
	}
}

func TestCRLDistributionPoints(t *testing.T) {
	c, _, env := setupFull(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "svc1",
		"bindings": []map[string]string{{"role": "service", "scope": "env/dev/**"}}})
	if leaf := issueClient(t, c, "nourl", "svc1"); len(leaf.CRLDistributionPoints) != 0 {
		t.Fatal("no public_url: no CRL URL")
	}
	env.cfg.PublicURL = "https://ceci.example.com/"
	inter := currentIntermediate(t, c)
	leaf := issueClient(t, c, "withurl", "svc1")
	want := "https://ceci.example.com/pki/crl/" + pki.IssuerKID(inter) + ".pem"
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != want {
		t.Fatalf("CDP: %v, want %s", leaf.CRLDistributionPoints, want)
	}
	off := false
	env.cfg.PKI.CRLDistributionPoints = &off
	if leaf := issueClient(t, c, "off", "svc1"); len(leaf.CRLDistributionPoints) != 0 {
		t.Fatal("crl_distribution_points: false")
	}
}

func TestIssuerBackfill(t *testing.T) {
	c, a, env := setupFull(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "svc1",
		"bindings": []map[string]string{{"role": "service", "scope": "env/dev/**"}}})
	inter := currentIntermediate(t, c)
	leaf := issueClient(t, c, "x", "svc1")
	serial := pki.SerialHex(leaf.SerialNumber)
	var fp string
	a.Store.R.QueryRow("SELECT issuer_fp FROM cert_serials WHERE serial = ?", serial).Scan(&fp)
	if fp != pki.Fingerprint(inter) {
		t.Fatalf("new serial issuer_fp %q", fp)
	}
	// Pretend these rows predate PR 4.
	a.Store.W.Exec("UPDATE cert_serials SET issuer_fp = ''")
	a.Store.W.Exec("INSERT INTO cert_serials(serial, not_after, created_at) VALUES('feed', ?, ?)", store.Now()+1000, store.Now())
	a.Store.W.Exec("DELETE FROM settings WHERE k = 'pki.issuer_fp_backfill'")
	if err := env.certs.EnsureCA(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.Store.R.QueryRow("SELECT issuer_fp FROM cert_serials WHERE serial = ?", serial).Scan(&fp)
	if fp != pki.Fingerprint(inter) {
		t.Fatalf("backfilled issuer_fp %q", fp)
	}
	a.Store.R.QueryRow("SELECT issuer_fp FROM cert_serials WHERE serial = 'feed'").Scan(&fp)
	if fp != "" {
		t.Fatal("a serial without a stored certificate must stay legacy")
	}
}

// ---- trust stream (RFC-005 8) ----

func TestTrustStream(t *testing.T) {
	c, a, env := setupFull(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "svc1",
		"bindings": []map[string]string{{"role": "service", "scope": "env/dev/**"}}})
	issueClient(t, c, "a", "svc1")
	issueClient(t, c, "b", "svc1")

	// Without read on "trust": 403, audited.
	narrow := serviceClient(t, c, "narrow", "service", "env/dev/**")
	if _, code := openStream(t, narrow, "/v1/trust/events", nil); code != 403 {
		t.Fatalf("narrow: %d", code)
	}
	if auditCount(t, env, "authz.read", "deny") == 0 {
		t.Fatal("refused stream not audited")
	}

	// Live: a revocation arrives as cert.revoked then crl.updated, with ids.
	st, code := openStream(t, c, "/v1/trust/events", nil)
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	if ev := st.next(false); ev.event != "ready" {
		t.Fatalf("first event %q", ev.event)
	}
	c.must(200, "POST", "/v1/certs/a/revoke", map[string]any{"reason": "key compromise"})
	ev1 := st.next(true)
	var d map[string]any
	json.Unmarshal([]byte(ev1.data), &d)
	if ev1.event != trust.CertRevoked || ev1.id == "" || d["sub"] != "ceci://svc/svc1" || d["purpose"] != "mtls" || len(d["issuer_kid"].(string)) != 16 {
		t.Fatalf("cert.revoked: %+v", ev1)
	}
	ev2 := st.next(true)
	if ev2.event != trust.CRLUpdated {
		t.Fatalf("crl.updated: %+v", ev2)
	}
	st.close()

	// Missed while disconnected: replayed after Last-Event-ID, in order, once.
	c.must(200, "POST", "/v1/certs/b/revoke", map[string]any{"reason": "superseded"})
	var pid int64
	a.Store.R.QueryRow("SELECT id FROM principals WHERE name = 'narrow'").Scan(&pid)
	c.must(204, "PATCH", fmt.Sprintf("/v1/principals/%d", pid), map[string]any{"disabled": true})
	st2, _ := openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": ev2.id})
	got := []string{}
	prev := ev2.id
	for i := 0; i < 3; i++ {
		ev := st2.next(true)
		if atoi(ev.id) != atoi(prev)+1 {
			t.Fatalf("ids not increasing: %s after %s", ev.id, prev)
		}
		prev = ev.id
		got = append(got, ev.event)
	}
	if strings.Join(got, ",") != "cert.revoked,crl.updated,principal.disabled" {
		t.Fatalf("replay: %v", got)
	}
	// Then live again, no duplicates of the replay.
	c.must(200, "POST", "/v1/pki/rotate-intermediate", nil)
	if ev := st2.next(true); ev.event != trust.CARotated {
		t.Fatalf("after replay: %+v", ev)
	}
	st2.close()

	// Ids the server cannot resume from: reload.
	var maxSeq int64
	a.Store.R.QueryRow("SELECT MAX(seq) FROM trust_events").Scan(&maxSeq)
	for name, id := range map[string]string{"garbage": "abc", "negative": "-1", "future": fmt.Sprint(maxSeq + 50)} {
		s, _ := openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": id})
		if ev := s.next(true); ev.event != "reload" {
			t.Errorf("%s: %+v", name, ev)
		}
		s.close()
	}
	// Pruned: the events after the id are gone.
	a.Store.W.Exec("DELETE FROM trust_events WHERE seq <= 3")
	s, _ := openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": "1"})
	if ev := s.next(true); ev.event != "reload" {
		t.Fatalf("pruned: %+v", ev)
	}
	s.close()
	// Up to date: nothing to replay, no reload.
	s, _ = openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": fmt.Sprint(maxSeq)})
	c.must(200, "POST", "/v1/pki/rotate-intermediate", nil)
	if ev := s.next(true); ev.event != trust.CARotated || ev.id != fmt.Sprint(maxSeq+1) {
		t.Fatalf("up to date: %+v", ev)
	}
	s.close()
}

func TestTrustReplayLimit(t *testing.T) {
	c, a, _ := setupFull(t)
	err := a.Store.Tx(context.Background(), func(tx *store.Tx) error {
		for i := 0; i < trustReplayMax+2; i++ {
			if _, err := trust.Record(context.Background(), tx, "test", map[string]any{"i": i}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": "1"})
	if ev := s.next(true); ev.event != "reload" {
		t.Fatalf("over the limit: %+v", ev)
	}
	s.close()
	s, _ = openStream(t, c, "/v1/trust/events", map[string]string{"Last-Event-ID": "2"})
	n := 0
	for ev := s.next(true); ; ev = s.next(true) {
		if ev.event != "test" {
			t.Fatalf("at the limit: %+v", ev)
		}
		if n++; n == trustReplayMax {
			break
		}
	}
	s.close()
}

// An event is streamed only when its transaction commits.
func TestTrustEventRollback(t *testing.T) {
	c, a, env := setupFull(t)
	s, _ := openStream(t, c, "/v1/trust/events", nil)
	s.next(false) // ready
	boom := errors.New("boom")
	err := a.Store.Tx(context.Background(), func(tx *store.Tx) error {
		if err := env.srv.Emit(context.Background(), tx, "test.rolled_back", map[string]any{}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	a.Store.Tx(context.Background(), func(tx *store.Tx) error {
		return env.srv.Emit(context.Background(), tx, "test.committed", map[string]any{})
	})
	if ev := s.next(true); ev.event != "test.committed" {
		t.Fatalf("rolled-back event streamed: %+v", ev)
	}
	var n int
	a.Store.R.QueryRow("SELECT COUNT(*) FROM trust_events WHERE type = 'test.rolled_back'").Scan(&n)
	if n != 0 {
		t.Fatal("rolled-back event stored")
	}
}

// Project streams are unchanged: trust events never reach them.
func TestProjectStreamIgnoresTrustEvents(t *testing.T) {
	c, _, env := setupFull(t)
	s, _ := openStream(t, c, "/v1/events", nil)
	s.next(false) // ready
	env.srv.st.Tx(context.Background(), func(tx *store.Tx) error {
		return env.srv.Emit(context.Background(), tx, trust.CertRevoked, map[string]any{"serial": "1"})
	})
	c.must(201, "PUT", "/v1/envs/dev/configs/x.env", map[string]any{"content": "A=1\n"})
	if ev := s.next(true); ev.event != "config" {
		t.Fatalf("project stream got %+v", ev)
	}
}

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}
