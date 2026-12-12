package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"ceci/internal/fleet"
	"ceci/internal/pki"
)

func projectID(t *testing.T, env *testEnv, name string) int64 {
	t.Helper()
	var id int64
	if err := env.srv.st.R.QueryRow("SELECT id FROM projects WHERE name = ?", name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func principalID(t *testing.T, env *testEnv, name string) int64 {
	t.Helper()
	var id int64
	if err := env.srv.st.R.QueryRow("SELECT id FROM principals WHERE name = ?", name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// addHost inserts a host the way fleet enrollment (PR 10) will.
func addHost(t *testing.T, env *testEnv, project int64, principal int64, certID any, serial, hostname, machine string, notAfter int64) int64 {
	t.Helper()
	res, err := env.srv.st.W.Exec(`INSERT INTO hosts(project_id, principal_id, hostname, hostname_norm, machine_hash, cert_id, serial,
		not_after, enrolled_at) VALUES(?,?,?,?,?,?,?,?,?)`, project, principal, hostname, strings.ToLower(hostname), machine, certID,
		serial, notAfter, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// TestHeartbeat: mTLS heartbeats update an existing host, batched; the
// inventory shows it (RFC-005 sections 9.2 and 9.3, PR 9).
func TestHeartbeat(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "audit-agent",
		"bindings": []map[string]string{{"role": "service", "scope": "proj/default/**"}}})
	agentC, leaf := enrollService(t, c, base, rootPEM, "audit-agent")
	beat := map[string]any{"agent_version": "1.4.0", "os": "windows", "arch": "amd64", "hostname": "PC-0001", "uptime_s": 60, "check_every_s": 300}

	// Not a host yet: accepted, nothing stored.
	if got := agentC.must(202, "POST", "/v1/agent/heartbeat", beat); got["host_id"].(float64) != 0 {
		t.Fatalf("not a host: %v", got)
	}
	if env.srv.hosts.Pending() != 0 {
		t.Fatal("a heartbeat of a certificate that is no host was kept")
	}

	var certID int64
	env.srv.st.R.QueryRow("SELECT id FROM certificates WHERE name = 'audit-agent-identity'").Scan(&certID)
	pid, svc := projectID(t, env, "default"), principalID(t, env, "audit-agent")
	hid := addHost(t, env, pid, svc, certID, pki.SerialHex(leaf.SerialNumber), "pc-0001", "m-1", leaf.NotAfter.UnixMilli())
	hp := fmt.Sprintf("/v1/projects/default/hosts/%d", hid)
	if h := c.must(200, "GET", hp, nil); h["last_seen_at"] != nil || h["status"] != "ok" || h["service"] != "audit-agent" {
		t.Fatalf("before any heartbeat: %v", h)
	}

	// ---- refused ----
	tok := serviceClient(t, c, "tokened", "service", "proj/default/**")
	tok.must(403, "POST", "/v1/agent/heartbeat", beat)
	c.must(403, "POST", "/v1/agent/heartbeat", beat) // a browser session
	// A token of the host's own service, sent over the host's TLS connection:
	// the request is the token's, not the certificate's.
	agentTok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": svc, "name": "t"})["token"].(string)
	both := *agentC
	both.token = agentTok
	both.must(403, "POST", "/v1/agent/heartbeat", beat)
	if auditCount(t, env, "host.heartbeat", "deny") != 3 {
		t.Fatal("refused heartbeats not audited")
	}
	for _, bad := range []map[string]any{{"hostname": ""}, {"hostname": "a\nb"}, {"hostname": strings.Repeat("h", 254)},
		{"agent_version": strings.Repeat("v", 65)}, {"os": "x\x00"}, {"uptime_s": -1}, {"check_every_s": 8 * 86400}, {"extra": 1}} {
		in := map[string]any{}
		for k, v := range beat {
			in[k] = v
		}
		for k, v := range bad {
			in[k] = v
		}
		agentC.must(400, "POST", "/v1/agent/heartbeat", in)
	}
	// Over 4 KB, even when every field is valid.
	padded, _ := json.Marshal(beat)
	if code, b := agentC.raw("POST", "/v1/agent/heartbeat", "application/json", []byte(strings.Replace(string(padded), "{", "{"+strings.Repeat(" ", 5000), 1))); code != 400 {
		t.Fatalf("a 5 KB heartbeat: %d %s", code, b)
	}
	if env.srv.hosts.Pending() != 0 {
		t.Fatal("a refused heartbeat was kept")
	}

	// ---- buffered, then written in one go ----
	if got := agentC.must(200, "POST", "/v1/agent/heartbeat", beat); got["host_id"].(float64) != float64(hid) {
		t.Fatalf("heartbeat: %v", got)
	}
	if h := c.must(200, "GET", hp, nil); h["last_seen_at"] != nil {
		t.Fatal("written before the flush")
	}
	if err := env.srv.hosts.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	h := c.must(200, "GET", hp, nil)
	if h["last_seen_at"] == nil || h["hostname"] != "PC-0001" || h["agent_version"] != "1.4.0" || h["os"] != "windows" ||
		h["last_ip"] != "127.0.0.1" || h["check_every_s"].(float64) != 300 {
		t.Fatalf("after flush: %v", h)
	}
	var detail string
	env.srv.st.R.QueryRow("SELECT detail FROM audit WHERE action = 'host.update' AND class = 'read'").Scan(&detail)
	if !strings.Contains(detail, `"agent_version":{"from":"","to":"1.4.0"}`) || !strings.Contains(detail, `"ip":{"from":"","to":"127.0.0.1"}`) ||
		!strings.Contains(detail, `"hostname":{"from":"pc-0001","to":"PC-0001"}`) {
		t.Fatalf("change audit: %s", detail)
	}
	// Only the latest of several heartbeats is written; changes in between
	// are folded into one from/to (the audit itself is sampled per host).
	agentC.must(200, "POST", "/v1/agent/heartbeat", beat)
	beat["agent_version"] = "1.5.0"
	agentC.must(200, "POST", "/v1/agent/heartbeat", beat)
	beat["agent_version"] = "1.6.0"
	agentC.must(200, "POST", "/v1/agent/heartbeat", beat)
	if env.srv.hosts.Pending() != 1 {
		t.Fatal("pending")
	}
	if ch := env.srv.hosts.PendingChanges(hid); fmt.Sprint(ch) != "map[agent_version:map[from:1.4.0 to:1.6.0]]" {
		t.Fatalf("pending changes: %v", ch)
	}
	env.srv.hosts.Flush(ctx)
	if h := c.must(200, "GET", hp, nil); h["agent_version"] != "1.6.0" {
		t.Fatal(h)
	}

	// ---- the host keeps its identity across a renewal ----
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, "audit-agent")
	ren := agentC.must(200, "POST", "/v1/pki/renew", map[string]any{"csr": string(csr)})
	newLeaf, _ := pki.ParseCert(ren["certificate"].(string))
	h = c.must(200, "GET", hp, nil)
	if h["serial"] != pki.SerialHex(newLeaf.SerialNumber) || int64(h["not_after"].(float64)) != newLeaf.NotAfter.UnixMilli() {
		t.Fatalf("after renewal: %v", h)
	}
	keyPEM, _ := pki.EncodeKey(key)
	renewed := tlsClient(t, base, rootPEM, []byte(ren["certificate"].(string)), keyPEM)
	renewed.must(200, "POST", "/v1/agent/heartbeat", beat)

	// ---- a revoked host, or a host of another service, is not updated ----
	env.srv.st.W.Exec("UPDATE hosts SET revoked_at = ? WHERE id = ?", time.Now().UnixMilli(), hid)
	renewed.must(202, "POST", "/v1/agent/heartbeat", beat)
	env.srv.st.W.Exec("UPDATE hosts SET revoked_at = NULL, principal_id = ? WHERE id = ?", principalID(t, env, "tokened"), hid)
	renewed.must(202, "POST", "/v1/agent/heartbeat", beat)
	env.srv.st.W.Exec("UPDATE hosts SET principal_id = ? WHERE id = ?", svc, hid)
	env.srv.hosts.Flush(ctx)

	// ---- who sees the inventory ----
	signer := serviceClient(t, c, "signer-only", "signer", "proj/default/signing")
	signer.must(403, "GET", "/v1/projects/default/hosts", nil)
	if auditCount(t, env, "authz.read", "deny") == 0 {
		t.Fatal("refused inventory read not audited")
	}
	viewer := serviceClient(t, c, "viewer", "viewer", "proj/default/**")
	if l := viewer.must(200, "GET", "/v1/projects/default/hosts", nil)["hosts"].([]any); len(l) != 1 {
		t.Fatalf("list: %v", l)
	}
	viewer.must(200, "GET", "/v1/hosts", nil) // the legacy prefix is the default project
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "plant2", "title": "Plant 2"})
	c.must(404, "GET", fmt.Sprintf("/v1/projects/plant2/hosts/%d", hid), nil)
	viewer.must(404, "GET", "/v1/projects/plant2/hosts", nil)
	c.must(404, "GET", "/v1/projects/default/hosts/abc", nil)
	if l := c.must(200, "GET", "/v1/projects/plant2/hosts", nil)["hosts"].([]any); len(l) != 0 {
		t.Fatal("hosts leak across projects")
	}

	// ---- seats and metrics ----
	env.srv.hosts.InvalidateSeats()
	if lic := c.must(200, "GET", "/v1/license", nil)["license"].(map[string]any); lic["seats_used"].(float64) != 1 {
		t.Fatalf("seats: %v", lic["seats_used"])
	}
	if counts, err := env.srv.hosts.Counts(ctx); err != nil || counts["ok"] != 1 {
		t.Fatalf("counts: %v %v", counts, err)
	}
	if v, err := env.srv.audit.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}
}

// TestHeartbeatFlushRetries: a failed write keeps the heartbeats.
func TestHeartbeatFlushRetries(t *testing.T) {
	_, _, env := setupFull(t)
	ctx := context.Background()
	pid, admin := projectID(t, env, "default"), principalID(t, env, "admin")
	addHost(t, env, pid, admin, nil, "ab12", "h1", "m-1", time.Now().Add(time.Hour).UnixMilli())
	if id, err := env.srv.hosts.Record(ctx, "AB12", admin, "10.0.0.1", fleet.Beat{Hostname: "h1"}); err != nil || id == 0 {
		t.Fatalf("record: %d %v", id, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := env.srv.hosts.Flush(cancelled); err == nil {
		t.Fatal("flush with a cancelled context")
	}
	if env.srv.hosts.Pending() != 1 {
		t.Fatal("a failed flush lost the heartbeat")
	}
	if err := env.srv.hosts.Flush(ctx); err != nil || env.srv.hosts.Pending() != 0 {
		t.Fatalf("retry: %v", err)
	}
	var ip string
	env.srv.st.R.QueryRow("SELECT last_ip FROM hosts").Scan(&ip)
	if ip != "10.0.0.1" {
		t.Fatal(ip)
	}
	// A host revoked between heartbeat and flush is not written.
	env.srv.hosts.Record(ctx, "ab12", admin, "10.0.0.9", fleet.Beat{Hostname: "h1"})
	env.srv.st.W.Exec("UPDATE hosts SET revoked_at = 1")
	env.srv.hosts.Flush(ctx)
	env.srv.st.R.QueryRow("SELECT last_ip FROM hosts").Scan(&ip)
	if ip != "10.0.0.1" {
		t.Fatal("a revoked host was updated")
	}
	env.srv.st.W.Exec("UPDATE hosts SET revoked_at = NULL")
	// Run flushes once more when it stops.
	env.srv.hosts.Record(ctx, "ab12", admin, "10.0.0.2", fleet.Beat{Hostname: "h1"})
	stop, cancel2 := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { env.srv.hosts.Run(stop); close(done) }()
	cancel2()
	<-done
	env.srv.st.R.QueryRow("SELECT last_ip FROM hosts").Scan(&ip)
	if ip != "10.0.0.2" {
		t.Fatal("no flush at shutdown")
	}
}

// TestHostInventoryAtScale: 2,000 hosts, every sort pages through all of
// them in order without temporary sorts, paging is stable under inserts,
// and the state filters agree with the statuses (RFC-005 section 13, PR 9).
func TestHostInventoryAtScale(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "plant2", "title": "Plant 2"})
	pid, p2, admin := projectID(t, env, "default"), projectID(t, env, "plant2"), principalID(t, env, "admin")
	now := time.Now().UnixMilli()
	rng := rand.New(rand.NewSource(1))
	tx, _ := env.srv.st.W.Begin()
	for i := 0; i < 2050; i++ {
		proj := pid
		if i >= 2000 {
			proj = p2
		}
		name := fmt.Sprintf("PC-%04d", rng.Intn(1500)) // duplicates on purpose
		if i%97 == 0 {
			name = fmt.Sprintf("LAB_%d", i)
		}
		var seen any
		if i%5 != 0 {
			// At least 7.5 minutes from every stale edge (15m, 30m, 3h), so
			// no host changes status while the test runs.
			seen = now - int64(rng.Intn(24)*900+450)*1000
		}
		var revoked any
		if i%41 == 0 {
			revoked = now
		}
		notAfter := now + int64(rng.Intn(290)*600-5700)*1000 // never within 5 minutes of now
		if _, err := tx.Exec(`INSERT INTO hosts(project_id, principal_id, hostname, hostname_norm, machine_hash, serial, not_after, last_ip,
			last_seen_at, check_every_s, enrolled_at, revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, proj, admin, name, strings.ToLower(name),
			fmt.Sprintf("m-%d", i), fmt.Sprintf("%04x", i), notAfter, fmt.Sprintf("10.1.%d.%d", i/250, i%250), seen,
			[]int{0, 300, 600, 3600}[i%4], now-7*86400*1000, revoked); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	addHost(t, env, pid, admin, nil, "ffff", "a%b_c", "m-x", now+3600_000)   // LIKE wildcards in a name
	addHost(t, env, pid, admin, nil, "fffe", "ÜBER-PC", "m-y", now+3600_000) // LIKE folds only ASCII case
	h := env.srv.hosts

	all := func(q fleet.Query) []fleet.Host {
		t.Helper()
		var out []fleet.Host
		for {
			start := time.Now()
			p, err := h.List(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("a page of %d took %v", q.Limit, d)
			}
			out = append(out, p.Hosts...)
			if p.NextCursor == "" {
				return out
			}
			q.Cursor = p.NextCursor
		}
	}
	key := map[string]func(x fleet.Host) string{
		"hostname":  func(x fleet.Host) string { return strings.ToLower(x.Hostname) },
		"not_after": func(x fleet.Host) string { return fmt.Sprintf("%020d", x.NotAfter) },
		"last_seen": func(x fleet.Host) string {
			if x.LastSeenAt == nil {
				return ""
			}
			return fmt.Sprintf("%020d", *x.LastSeenAt)
		},
	}
	for _, s := range []string{"hostname", "not_after", "last_seen"} {
		got := all(fleet.Query{Project: "default", Sort: s, Limit: 137})
		ids := map[int64]bool{}
		for i, x := range got {
			if ids[x.ID] || x.Project != "default" {
				t.Fatalf("%s: host %d twice or from %s", s, x.ID, x.Project)
			}
			ids[x.ID] = true
			if i > 0 {
				a, b := key[s](got[i-1]), key[s](x)
				if a > b || (a == b && got[i-1].ID > x.ID) {
					t.Fatalf("%s: out of order at %d", s, i)
				}
			}
		}
		if len(got) != 2002 {
			t.Fatalf("%s: %d hosts", s, len(got))
		}
		// The query never sorts in a temporary b-tree.
		rows, _ := env.srv.st.R.Query("EXPLAIN QUERY PLAN "+fleet.ListSQL(s), "default", 100)
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			rows.Scan(&id, &parent, &notused, &detail)
			plan = append(plan, detail)
		}
		rows.Close()
		if p := strings.Join(plan, "; "); strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("%s sorts without an index: %s", s, p)
		}
	}

	// ---- paging is stable while hosts are added ----
	first, _ := h.List(ctx, fleet.Query{Project: "default", Sort: "hostname", Limit: 300})
	addHost(t, env, pid, admin, nil, "fff1", "aaa-new", "m-new1", now+3600_000) // before the cursor
	addHost(t, env, pid, admin, nil, "fff2", "zzz-new", "m-new2", now+3600_000) // after it
	rest := all(fleet.Query{Project: "default", Sort: "hostname", Limit: 300, Cursor: first.NextCursor})
	seen := map[int64]bool{}
	for _, x := range append(first.Hosts, rest...) {
		if seen[x.ID] {
			t.Fatalf("host %d twice after inserts", x.ID)
		}
		seen[x.ID] = true
	}
	if len(seen) != 2003 { // the 2,002 plus zzz-new; aaa-new sorts before the cursor
		t.Fatalf("after inserts: %d", len(seen))
	}

	// ---- states agree with statuses; counts agree with both ----
	everything := all(fleet.Query{Project: "default", Limit: 500})
	byStatus := map[string]int{}
	for _, x := range everything {
		byStatus[x.Status]++
	}
	for _, st := range []string{"stale", "expired", "revoked"} {
		got := all(fleet.Query{Project: "default", State: st, Limit: 500})
		for _, x := range got {
			if x.Status != st {
				t.Fatalf("state=%s returned a %s host", st, x.Status)
			}
		}
		if len(got) != byStatus[st] || len(got) == 0 {
			t.Fatalf("state=%s: %d, statuses say %d", st, len(got), byStatus[st])
		}
	}
	if active := all(fleet.Query{Project: "default", State: "active", Limit: 500}); len(active) != len(everything)-byStatus["revoked"] {
		t.Fatal("state=active")
	}
	counts, _ := h.Counts(ctx)
	for _, x := range all(fleet.Query{Project: "plant2", Limit: 500}) {
		byStatus[x.Status]++
	}
	for st, n := range byStatus {
		if counts[st] != int64(n) {
			t.Fatalf("counts %v, listed %v", counts, byStatus)
		}
	}
	// A host never seen is stale once 3x the default interval passed since enrollment.
	for _, x := range everything {
		if x.LastSeenAt == nil && x.RevokedAt == nil && x.NotAfter > now && x.EnrolledAt < now-fleet.StaleAfter(3600).Milliseconds() && x.Status != "stale" {
			t.Fatalf("never-seen host %d is %s", x.ID, x.Status)
		}
		if x.LastSeenAt != nil && x.RevokedAt == nil && x.NotAfter > now+60_000 {
			age, limit := now-*x.LastSeenAt, fleet.StaleAfter(x.CheckEveryS).Milliseconds()
			if age > limit-120_000 && age < limit+120_000 {
				continue // too close to the edge for a test that takes seconds under -race
			}
			if (x.Status == "stale") != (age > limit) {
				t.Fatalf("host %d seen %ds ago every %ds: %s", x.ID, (now-*x.LastSeenAt)/1000, x.CheckEveryS, x.Status)
			}
		}
	}

	// ---- filters over HTTP ----
	hp := "/v1/projects/default/hosts"
	list := func(q string) []any {
		t.Helper()
		return c.must(200, "GET", hp+q, nil)["hosts"].([]any)
	}
	if l := list("?q=" + url.QueryEscape("a%b_c")); len(l) != 1 {
		t.Fatalf("q with wildcards: %d", len(l))
	}
	if l := list("?q=" + url.QueryEscape("_")); len(l) != 1+len(list("?q=lab_&limit=500")) {
		t.Fatalf("q=_ is not a wildcard: %d", len(l))
	}
	if l := list("?q=PC-00&limit=500"); len(l) == 0 {
		t.Fatal("q prefix")
	} else {
		for _, x := range l {
			if !strings.Contains(strings.ToLower(x.(map[string]any)["hostname"].(string)), "pc-00") {
				t.Fatal("q matched another host")
			}
		}
	}
	if l := list("?q=" + url.QueryEscape("ÜBER")); len(l) != 1 {
		t.Fatalf("q with non-ASCII letters: %d", len(l))
	}
	if l := list("?ip=10.1.0.5"); len(l) != 1 || l[0].(map[string]any)["last_ip"] != "10.1.0.5" {
		t.Fatalf("ip: %v", l)
	}
	if l := list("?serial=FFFF"); len(l) != 1 {
		t.Fatalf("serial: %v", l)
	}
	soon := list("?expires_before=2h&limit=500")
	for _, x := range soon {
		if int64(x.(map[string]any)["not_after"].(float64)) >= time.Now().Add(2*time.Hour).UnixMilli() {
			t.Fatal("expires_before")
		}
	}
	if len(soon) == 0 || len(list("?expires_before="+url.QueryEscape(time.Now().Add(2*time.Hour).UTC().Format(time.RFC3339))+"&limit=500")) != len(soon) {
		t.Fatal("expires_before as RFC 3339")
	}
	for _, x := range list("?seen_before=1h&limit=500") {
		if s := x.(map[string]any)["last_seen_at"]; s != nil && int64(s.(float64)) >= time.Now().Add(-time.Hour).UnixMilli() {
			t.Fatal("seen_before")
		}
	}
	page := c.must(200, "GET", hp+"?limit=5&sort=not_after", nil)
	cur := page["next_cursor"].(string)
	for _, bad := range []string{"?limit=501", "?limit=-1", "?limit=x", "?sort=ip", "?state=gone", "?ip=10.1", "?expires_before=soon",
		"?cursor=!!", "?cursor=" + cur, // a not_after cursor under sort=hostname
		"?sort=last_seen&cursor=" + cur, // and under sort=last_seen
		"?sort=not_after&cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"not_after","v":"x","i":1}`)),
		"?sort=last_seen&cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"last_seen","v":1.5,"i":1}`)),
		"?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"hostname","v":"a","i":0}`)),
	} {
		c.must(400, "GET", hp+bad, nil)
	}
	if next := c.must(200, "GET", hp+"?limit=5&sort=not_after&cursor="+cur, nil)["hosts"].([]any); len(next) != 5 {
		t.Fatal("second page")
	}
	_ = json.Valid
	_ = sort.Strings
	_ = http.StatusOK
}
