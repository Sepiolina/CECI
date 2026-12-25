package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/config"
	"ceci/internal/store"
)

// Optional features. Each is on until an owner turns it off in Settings →
// Features; one named under `features` in ceci.yaml is fixed there and the web
// app cannot change it. Off refuses new use and hides the screens. It deletes
// nothing and stops nothing that already works: public certificates and fleet
// hosts keep renewing, and listing, revoking and removing stay possible.

const featuresKey = "features"

type featureSet struct {
	mu     sync.Mutex                      // held while changing one
	chosen atomic.Pointer[map[string]bool] // chosen in the web app; replaced, never modified
}

func readFeatures(ctx context.Context, q store.Querier) (map[string]bool, error) {
	m := map[string]bool{}
	v, err := store.GetSetting(ctx, q, featuresKey)
	if errors.Is(err, store.ErrNotFound) {
		return m, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(v), &m)
	}
	if err != nil { // do not guess: that could turn something back on
		return nil, fmt.Errorf("read the feature switches: %w", err)
	}
	return m, nil
}

func (s *Server) loadFeatures(ctx context.Context) error {
	m, err := readFeatures(ctx, s.st.R)
	if err == nil {
		s.features.chosen.Store(&m)
	}
	return err
}

// feature reports whether name is on, and whether ceci.yaml decides that.
func (s *Server) feature(name string) (on, fixed bool) {
	if on, fixed = s.cfg.Features[name]; fixed {
		return on, true
	}
	on, chosen := (*s.features.chosen.Load())[name]
	return on || !chosen, false
}

// needFeature refuses the request when name is off. Refusals to someone signed
// in are audited; anonymous ones only counted, so that nobody can fill the log.
func (s *Server) needFeature(w http.ResponseWriter, r *http.Request, name string) bool {
	on, fixed := s.feature(name)
	if on {
		return true
	}
	where := "an owner can turn it on in Settings → Features"
	if fixed {
		where = "it is set under features in ceci.yaml"
	}
	s.metrics.deny("feature")
	if principal(r) != nil {
		e := s.ev(r, "feature.use", "feature/"+name, "")
		e.Outcome, e.Reason = audit.OutcomeDeny, "turned off"
		s.audit.Log(r.Context(), e)
	}
	problem(w, 403, config.Features[name]+" is turned off on this CECI ("+where+")")
	return false
}

// ifFeature lets a route through only while the feature is on.
func (s *Server) ifFeature(name string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.needFeature(w, r, name) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

type featureInfo struct {
	On    bool `json:"on"`
	Fixed bool `json:"fixed"`            // set in ceci.yaml
	InUse *int `json:"in_use,omitempty"` // owners only: what keeps existing when it is off
}

// What each feature has in use now.
var featureUse = map[string]string{
	"passkeys": "SELECT COUNT(DISTINCT principal_id) FROM passkeys",
	"acme":     "SELECT COUNT(*) FROM certificates WHERE source = 'acme' AND revoked_at IS NULL",
	"fleet":    "SELECT COUNT(*) FROM hosts WHERE revoked_at IS NULL",
}

// GET /v1/features: every signed-in caller may know what is on. Owners also
// get the state of the parts that only ceci.yaml switches.
func (s *Server) handleListFeatures(w http.ResponseWriter, r *http.Request) {
	owner := principal(r).IsOwner()
	list := map[string]featureInfo{}
	for name := range config.Features {
		var f featureInfo
		f.On, f.Fixed = s.feature(name)
		if q := featureUse[name]; q != "" && owner {
			f.InUse = new(int)
			if err := s.st.R.QueryRowContext(r.Context(), q).Scan(f.InUse); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		list[name] = f
	}
	out := map[string]any{"features": list}
	if owner {
		out["config"] = map[string]bool{
			"oidc":          s.cfg.Auth.OIDC.Enabled,
			"totp_required": s.cfg.Auth.TOTP == "required",
			"mtls":          s.cfg.MTLSListen != "",
			"backups":       s.backups != nil && s.backups.Scheduled(),
			"metrics":       s.cfg.Metrics.Enabled,
		}
	}
	writeJSON(w, 200, out)
}

// PUT /v1/features/{name} {"on": false} (owner).
func (s *Server) handleSetFeature(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !s.ownerOnly(w, r, "feature/"+name, "only an owner can turn features on or off") {
		return
	}
	if _, ok := config.Features[name]; !ok {
		problem(w, 404, "there is no feature "+name)
		return
	}
	var in struct {
		On *bool `json:"on"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.On == nil {
		problem(w, 400, "say whether it is on: true or false")
		return
	}
	s.features.mu.Lock()
	defer s.features.mu.Unlock()
	was, fixed := s.feature(name)
	if fixed {
		problem(w, 409, "this is set under features in ceci.yaml; change it there and restart CECI")
		return
	}
	if was != *in.On {
		var chosen map[string]bool
		err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
			var err error
			if chosen, err = readFeatures(r.Context(), tx); err != nil {
				return err
			}
			chosen[name] = *in.On
			b, _ := json.Marshal(chosen)
			if err := store.SetSetting(r.Context(), tx, featuresKey, string(b)); err != nil {
				return err
			}
			e := s.ev(r, "settings.feature", "feature/"+name, "")
			e.Detail = mergeDetail(e.Detail, map[string]any{"on": *in.On})
			return s.audit.LogTx(r.Context(), tx, e)
		})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.features.chosen.Store(&chosen)
	}
	writeJSON(w, 200, featureInfo{On: *in.On})
}
