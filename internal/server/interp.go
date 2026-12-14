package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/configs"
	"ceci/internal/interp"
)

// ${kv:collection/key} interpolation in configs (RFC-005 section 10.1).
//
// Rendering runs as the caller: each reference gets exactly the checks of a
// KV GET by that caller (read on the key, then private rows and row-level
// security). The network policy is the config's own environment, which the
// route guard has already checked, because references resolve only in the
// config's project and environment. Any refusal fails the whole render:
// nothing is returned and only the refusal is audited.

// maxInterpRefs is the reference limit, also enforced when a template is saved.
var maxInterpRefs = interp.Default.Refs

// validateTemplate checks a template on write: the reference grammar and
// count, then the format with every reference replaced by a placeholder.
func validateTemplate(format string, content []byte) error {
	plain, err := interp.Validate(content, maxInterpRefs)
	if err != nil {
		return errStatus(400, "%s", err.Error())
	}
	if _, err := configs.Parse(format, plain); err != nil {
		return errStatus(400, "%s", err.Error())
	}
	return nil
}

type kvRead struct {
	coll *Collection
	key  string
}

// renderConfig expands the references of tmpl as the caller of r. It returns
// the number of distinct keys read.
func (s *Server) renderConfig(r *http.Request, c *ConfigFile, tmpl []byte) ([]byte, int, error) {
	p := principal(r)
	via := "config/" + c.Name
	colls := map[string]*Collection{}
	var reads []kvRead
	resolve := func(ref interp.Ref) (string, bool, error) {
		res := keyResource(c.Project, c.Env, ref.Collection, ref.Key)
		if !p.Can(auth.PermRead, res) {
			s.metrics.deny("permission")
			e := s.ev(r, "authz.read", res, c.Env)
			e.Outcome, e.Reason = audit.OutcomeDeny, "missing permission read"
			e.Detail = mergeDetail(e.Detail, map[string]any{"via": via})
			s.audit.Log(r.Context(), e)
			return "", false, errStatus(403, "%s: you do not have %q permission on %s", ref, auth.PermRead, res)
		}
		coll, ok := colls[ref.Collection]
		if !ok {
			var err error
			coll, err = getColl(r.Context(), s.st.R, c.Project, c.Env, ref.Collection)
			var he *httpError
			if errors.As(err, &he) && he.status == 404 {
				return "", false, errStatus(422, "%s: collection %s not found in %s", ref, ref.Collection, c.Env)
			}
			if err != nil {
				return "", false, err
			}
			colls[ref.Collection] = coll
		}
		it, err := getItem(r.Context(), s.st.R, coll.ID, ref.Key)
		if err != nil {
			return "", false, err
		}
		// A row the caller may not read looks missing, as with KV GET (404),
		// so a render cannot tell a hidden key from an absent one.
		if it != nil {
			if why := s.rowCheck(r, coll, "read", it, ref.Key, nil); why != "" {
				s.denyRow(r, coll, "kv.get", ref.Key, why)
				it = nil
			}
		}
		if it == nil {
			return "", false, errStatus(422, "%s: key not found", ref)
		}
		if coll.ValueType == "bytes" {
			return "", false, errStatus(422, "%s: values of a bytes collection cannot be interpolated", ref)
		}
		v, err := s.decodeValue(coll, it)
		if err != nil {
			return "", false, err
		}
		reads = append(reads, kvRead{coll, ref.Key})
		switch x := v.(type) {
		case json.RawMessage: // stored compact
			return string(x), false, nil
		case string:
			return x, true, nil
		}
		return "", false, fmt.Errorf("unexpected value type %T", v)
	}
	out, err := interp.Render(tmpl, resolve, interp.Default)
	if err != nil {
		return nil, 0, err
	}
	// Only a complete render disclosed anything, so reads are audited now.
	for _, rd := range reads {
		s.readEvent(r, rd.coll, "kv.get", keyResource(c.Project, c.Env, rd.coll.Name, rd.key), map[string]any{"via": via})
	}
	return out, len(reads), nil
}

// failRender answers a failed render: template errors are 422 (a cycle also
// lists its path), refusals and lookups keep their own status.
func (s *Server) failRender(w http.ResponseWriter, r *http.Request, err error) {
	var ce *interp.CycleError
	switch {
	case errors.As(err, &ce):
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(422)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": http.StatusText(422),
			"status": 422, "detail": err.Error(), "cycle": ce.Path})
	case interp.IsRenderError(err):
		problem(w, 422, err.Error())
	default:
		s.fail(w, r, err)
	}
}
