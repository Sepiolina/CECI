package server

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/license"
	"ceci/internal/store"
)

// metrics are counters kept in memory since the start, written in the
// Prometheus text format at /metrics. They hold counts and names only:
// never values, secrets or who did what.
type metrics struct {
	mu       sync.Mutex
	requests map[[3]string]float64 // route, method, status class
	latency  map[string]*histogram // route
	denied   map[string]float64    // why: login, permission, ip, row, csrf
	kvSwept  float64
}

var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

type histogram struct {
	counts []float64 // per bucket, cumulative at write time
	sum    float64
	n      float64
}

func newMetrics() *metrics {
	return &metrics{requests: map[[3]string]float64{}, latency: map[string]*histogram{}, denied: map[string]float64{}}
}

func (m *metrics) observe(route, method string, status int, d time.Duration) {
	class := strconv.Itoa(status/100) + "xx"
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[[3]string{route, method, class}]++
	h := m.latency[route]
	if h == nil {
		h = &histogram{counts: make([]float64, len(latencyBuckets))}
		m.latency[route] = h
	}
	sec := d.Seconds()
	for i, b := range latencyBuckets {
		if sec <= b {
			h.counts[i]++
		}
	}
	h.sum += sec
	h.n++
}

func (m *metrics) deny(why string) {
	m.mu.Lock()
	m.denied[why]++
	m.mu.Unlock()
}

func (m *metrics) swept(n int64) {
	m.mu.Lock()
	m.kvSwept += float64(n)
	m.mu.Unlock()
}

// routeOf is the request's route pattern (low cardinality: no keys or names).
func routeOf(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" && p != "/*" {
			return strings.TrimSuffix(p, "/")
		}
	}
	if strings.HasPrefix(r.URL.Path, "/v1/") {
		return "unmatched"
	}
	return "ui"
}

// metricsAllowed: from an address in metrics.allow_cidrs, or with a token
// that has read on "metrics" (e.g. a service bound viewer@metrics).
func (s *Server) metricsAllowed(r *http.Request) bool {
	if p := principal(r); p != nil && p.Can(auth.PermRead, "metrics") {
		return true
	}
	ip, err := netip.ParseAddr(info(r).IP)
	if err != nil {
		return false
	}
	for _, c := range s.cfg.Metrics.AllowCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Metrics.Enabled {
		problem(w, 404, "metrics are turned off (metrics.enabled in ceci.yaml)")
		return
	}
	if !s.metricsAllowed(r) {
		s.metrics.deny("metrics")
		e := s.ev(r, "authz.read", "metrics", "")
		e.Outcome, e.Reason = audit.OutcomeDeny, "not in metrics.allow_cidrs and no read on metrics"
		s.audit.Log(r.Context(), e)
		problem(w, 403, "metrics: allowed from metrics.allow_cidrs, or with a token that has read on \"metrics\"")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	mw := &metricWriter{w: w}
	s.writeMetrics(r, mw)
}

type metricWriter struct {
	w    io.Writer
	seen map[string]bool
}

func (m *metricWriter) head(name, typ, help string) {
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	if !m.seen[name] {
		m.seen[name] = true
		fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
}

func (m *metricWriter) val(name string, v float64, labels ...string) {
	var b strings.Builder
	b.WriteString(name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(labels[i])
			b.WriteString(`="`)
			b.WriteString(escLabel(labels[i+1]))
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}
	fmt.Fprintf(m.w, "%s %s\n", b.String(), strconv.FormatFloat(v, 'g', -1, 64))
}

func escLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func (s *Server) writeMetrics(r *http.Request, w *metricWriter) {
	ctx := r.Context()
	w.head("ceci_build_info", "gauge", "CECI version.")
	w.val("ceci_build_info", 1, "version", s.version, "go", runtime.Version())
	w.head("ceci_start_time_seconds", "gauge", "When this CECI process started (unix seconds).")
	w.val("ceci_start_time_seconds", float64(s.started.Unix()))

	// Counters since start.
	s.metrics.mu.Lock()
	reqKeys := make([][3]string, 0, len(s.metrics.requests))
	for k := range s.metrics.requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool { return strings.Join(reqKeys[i][:], " ") < strings.Join(reqKeys[j][:], " ") })
	w.head("ceci_http_requests_total", "counter", "HTTP requests by route, method and status class.")
	for _, k := range reqKeys {
		w.val("ceci_http_requests_total", s.metrics.requests[k], "route", k[0], "method", k[1], "code", k[2])
	}
	routes := make([]string, 0, len(s.metrics.latency))
	for k := range s.metrics.latency {
		routes = append(routes, k)
	}
	sort.Strings(routes)
	w.head("ceci_http_request_duration_seconds", "histogram", "HTTP request time by route.")
	for _, rt := range routes {
		h := s.metrics.latency[rt]
		for i, b := range latencyBuckets {
			w.val("ceci_http_request_duration_seconds_bucket", h.counts[i], "route", rt, "le", strconv.FormatFloat(b, 'g', -1, 64))
		}
		w.val("ceci_http_request_duration_seconds_bucket", h.n, "route", rt, "le", "+Inf")
		w.val("ceci_http_request_duration_seconds_sum", h.sum, "route", rt)
		w.val("ceci_http_request_duration_seconds_count", h.n, "route", rt)
	}
	w.head("ceci_denied_total", "counter", "Refused requests by reason: login, permission, ip, row, metrics, license, token.")
	for _, why := range []string{"login", "permission", "ip", "row", "metrics", "license", "token"} {
		w.val("ceci_denied_total", s.metrics.denied[why], "reason", why)
	}
	w.head("ceci_kv_expired_total", "counter", "Expired keys removed by the sweeper.")
	w.val("ceci_kv_expired_total", s.metrics.kvSwept)
	s.metrics.mu.Unlock()

	// Current state, read now.
	now := store.Now()
	var keys, expiring, colls, configs int64
	_ = s.st.R.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM kv WHERE expires_at IS NULL OR expires_at > ?1),
		(SELECT COUNT(*) FROM kv WHERE expires_at > ?1 AND expires_at <= ?1 + 3600000),
		(SELECT COUNT(*) FROM collections), (SELECT COUNT(*) FROM config_files)`, now).Scan(&keys, &expiring, &colls, &configs)
	w.head("ceci_kv_keys", "gauge", "Live keys in all collections.")
	w.val("ceci_kv_keys", float64(keys))
	w.head("ceci_kv_keys_expiring_1h", "gauge", "Keys that expire within an hour.")
	w.val("ceci_kv_keys_expiring_1h", float64(expiring))
	w.head("ceci_collections", "gauge", "Collections.")
	w.val("ceci_collections", float64(colls))
	w.head("ceci_config_files", "gauge", "Config files.")
	w.val("ceci_config_files", float64(configs))

	w.head("ceci_cert_expiry_seconds", "gauge", "Seconds until a certificate expires (negative: expired). Revoked ones are left out.")
	if rows, err := s.st.R.QueryContext(ctx, `SELECT name, source, not_after FROM certificates WHERE revoked_at IS NULL ORDER BY name`); err == nil {
		for rows.Next() {
			var name, source string
			var na int64
			if rows.Scan(&name, &source, &na) == nil {
				w.val("ceci_cert_expiry_seconds", float64(na-now)/1000, "name", name, "source", source)
			}
		}
		rows.Close()
	}

	if st, err := os.Stat(s.cfg.DBPath()); err == nil {
		w.head("ceci_db_size_bytes", "gauge", "Size of the database file.")
		w.val("ceci_db_size_bytes", float64(st.Size()))
	}
	if s.backups != nil {
		b := s.backups.Status(ctx)
		ok := 0.0
		if b.LastOK {
			ok = 1
		}
		w.head("ceci_backup_last_run_timestamp_seconds", "gauge", "When the last backup ran (0: never).")
		w.val("ceci_backup_last_run_timestamp_seconds", float64(b.LastAt)/1000)
		w.head("ceci_backup_last_ok", "gauge", "1 if the last backup succeeded.")
		w.val("ceci_backup_last_ok", ok)
		if files, err := s.backups.List(); err == nil && len(files) > 0 {
			w.head("ceci_backup_last_success_timestamp_seconds", "gauge", "When the newest backup file was made.")
			w.val("ceci_backup_last_success_timestamp_seconds", float64(files[0].CreatedAt)/1000)
		}
	}
	s.writeLicenseMetrics(w)
	s.writeHostMetrics(w)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	w.head("go_goroutines", "gauge", "Goroutines.")
	w.val("go_goroutines", float64(runtime.NumGoroutine()))
	w.head("go_memstats_heap_alloc_bytes", "gauge", "Heap in use.")
	w.val("go_memstats_heap_alloc_bytes", float64(ms.HeapAlloc))
}

// writeLicenseMetrics: RFC-005 section 5.8.
func (s *Server) writeLicenseMetrics(w *metricWriter) {
	st := s.licenseStatus()
	w.head("ceci_license_state", "gauge", "License state, one-hot: unlicensed, not_yet_valid, active, grace, expired.")
	for _, x := range license.States {
		v := 0.0
		if st.State == x {
			v = 1
		}
		w.val("ceci_license_state", v, "state", string(x))
	}
	if st.LicenseID == "" {
		return
	}
	w.head("ceci_license_expiry_seconds", "gauge", "Seconds until the license's not_after (negative once past).")
	w.val("ceci_license_expiry_seconds", float64(st.NotAfter-st.Now)/1000)
	w.head("ceci_license_grace_end_seconds", "gauge", "Seconds until the grace period ends (negative once past).")
	w.val("ceci_license_grace_end_seconds", float64(st.GraceEnd-st.Now)/1000)
	if st.SeatsUsed != nil || st.MaxAgents > 0 {
		w.head("ceci_license_seats", "gauge", "Fleet seats: used, and max when the license limits them.")
		if st.SeatsUsed != nil {
			w.val("ceci_license_seats", float64(*st.SeatsUsed), "kind", "used")
		}
		if st.MaxAgents > 0 {
			w.val("ceci_license_seats", float64(st.MaxAgents), "kind", "max")
		}
	}
	w.head("ceci_license_info", "gauge", "The active license.")
	w.val("ceci_license_info", 1, "license_id", st.LicenseID)
}
