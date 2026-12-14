// Package interp renders ${kv:<collection>/<key>} references in config
// templates (RFC-005 section 10.1).
//
// Grammar, applied only to files that opted in:
//
//   - ${kv:<collection>/<key>} is a reference. <collection> matches
//     CollectionRe; <key> is everything up to the next '}', with %XX decoded,
//     so keys containing '}' or '%' are written as %7D and %25.
//   - $${ is a literal ${ (so "$${kv:a/b}" renders as the text "${kv:a/b}").
//   - Anything else, including ${VAR} without the kv: prefix, is copied as is.
//
// The package knows nothing about storage or permissions: the caller passes a
// Resolver. Values a resolver marks as templates (string values) are rendered
// again, depth first, with cycle detection and the limits in Limits.
package interp

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// CollectionRe is the collection name rule, shared with the KV API.
var CollectionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Limits bound one render. Zero means unlimited.
type Limits struct {
	Depth int // how deeply references may nest inside values
	Refs  int // reference occurrences in total, nested ones included
	Size  int // bytes of rendered output (also of every expanded value)
}

// Default is the RFC-005 section 10.1 limit set.
var Default = Limits{Depth: 8, Refs: 256, Size: 1 << 20}

// Ref is one parsed reference.
type Ref struct {
	Collection string
	Key        string
}

// String is the reference as it would be written, without "${" and "}".
func (r Ref) String() string {
	return "kv:" + r.Collection + "/" + strings.NewReplacer("%", "%25", "}", "%7D").Replace(r.Key)
}

// Resolver returns the value of a reference. template reports whether the
// value may itself contain references (string values) or is copied verbatim
// (JSON values). An error stops the render and is returned unchanged.
type Resolver func(Ref) (value string, template bool, err error)

// SyntaxError is a malformed reference.
type SyntaxError struct {
	Offset int // byte offset in the text that contains it
	In     string
	Msg    string
}

func (e *SyntaxError) Error() string {
	if e.In != "" {
		return fmt.Sprintf("%s: %s (at byte %d of its value)", e.In, e.Msg, e.Offset)
	}
	return fmt.Sprintf("%s (at byte %d)", e.Msg, e.Offset)
}

// CycleError is a reference that (indirectly) contains itself. Path starts
// and ends with the same reference.
type CycleError struct{ Path []string }

func (e *CycleError) Error() string {
	return "reference cycle: " + strings.Join(e.Path, " -> ")
}

// LimitError is a render that went over one of the Limits.
type LimitError struct{ Msg string }

func (e *LimitError) Error() string { return e.Msg }

// ValidKey is the key rule of the KV API: 1-512 bytes of printable UTF-8.
func ValidKey(k string) bool {
	return k != "" && len(k) <= 512 && utf8.ValidString(k) &&
		!strings.ContainsFunc(k, func(c rune) bool { return c < 0x20 || c == 0x7f })
}

const refOpen = "${kv:"

// Render expands every reference in tmpl.
func Render(tmpl []byte, resolve Resolver, lim Limits) ([]byte, error) {
	r := &renderer{resolve: resolve, lim: lim, cache: map[Ref]string{}}
	var out strings.Builder
	if err := r.expand(string(tmpl), "", 0, &out); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

// Validate checks the grammar of tmpl and the reference count, and returns
// tmpl with every reference replaced by "0" and every "$${" by "${". A "0"
// fits both a quoted and a bare position in every config format, so the
// result can be parsed to check that the template is otherwise well formed.
func Validate(tmpl []byte, maxRefs int) ([]byte, error) {
	return Render(tmpl, func(Ref) (string, bool, error) { return "0", false, nil }, Limits{Refs: maxRefs})
}

// Refs lists the distinct references of tmpl in order of first appearance
// (not those inside values).
func Refs(tmpl []byte) ([]Ref, error) {
	seen := map[Ref]bool{}
	var out []Ref
	_, err := Render(tmpl, func(ref Ref) (string, bool, error) {
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
		return "", false, nil
	}, Limits{})
	return out, err
}

type renderer struct {
	resolve Resolver
	lim     Limits
	count   int
	stack   []Ref
	cache   map[Ref]string // fully expanded values
}

func (r *renderer) write(b *strings.Builder, s string) error {
	if r.lim.Size > 0 && b.Len()+len(s) > r.lim.Size {
		return &LimitError{Msg: fmt.Sprintf("rendered content is larger than %d bytes", r.lim.Size)}
	}
	b.WriteString(s)
	return nil
}

// expand renders text into b. in names the reference whose value text is
// ("" for the template itself); depth is how many references enclose it.
func (r *renderer) expand(text, in string, depth int, b *strings.Builder) error {
	pos := 0
	for pos < len(text) {
		i := strings.IndexByte(text[pos:], '$')
		if i < 0 {
			return r.write(b, text[pos:])
		}
		if err := r.write(b, text[pos:pos+i]); err != nil {
			return err
		}
		pos += i
		rest := text[pos:]
		switch {
		case strings.HasPrefix(rest, "$${"):
			if err := r.write(b, "${"); err != nil {
				return err
			}
			pos += 3
		case strings.HasPrefix(rest, refOpen):
			end := strings.IndexByte(rest, '}')
			if end < 0 {
				return &SyntaxError{In: in, Offset: pos, Msg: "unterminated ${kv: reference"}
			}
			ref, msg := parseRef(rest[len(refOpen):end])
			if msg != "" {
				return &SyntaxError{In: in, Offset: pos, Msg: fmt.Sprintf("${%s}: %s", clip(rest[2:end]), msg)}
			}
			if err := r.ref(ref, depth+1, b); err != nil {
				return err
			}
			pos += end + 1
		default:
			if err := r.write(b, "$"); err != nil {
				return err
			}
			pos++
		}
	}
	return nil
}

func clip(s string) string {
	if len(s) <= 80 {
		return s
	}
	cut := 80
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func parseRef(body string) (Ref, string) {
	coll, rawKey, ok := strings.Cut(body, "/")
	if !ok {
		return Ref{}, "expected <collection>/<key>"
	}
	if !CollectionRe.MatchString(coll) {
		return Ref{}, fmt.Sprintf("invalid collection name %q", coll)
	}
	key, err := url.PathUnescape(rawKey)
	if err != nil {
		return Ref{}, "invalid %XX escape in the key"
	}
	if !ValidKey(key) {
		return Ref{}, "the key must be 1-512 bytes of printable UTF-8"
	}
	return Ref{Collection: coll, Key: key}, ""
}

func (r *renderer) ref(ref Ref, depth int, b *strings.Builder) error {
	for i, open := range r.stack {
		if open == ref {
			path := make([]string, 0, len(r.stack)-i+1)
			for _, x := range r.stack[i:] {
				path = append(path, x.String())
			}
			return &CycleError{Path: append(path, ref.String())}
		}
	}
	if r.lim.Depth > 0 && depth > r.lim.Depth {
		return &LimitError{Msg: fmt.Sprintf("%s: references nest more than %d levels deep", ref, r.lim.Depth)}
	}
	r.count++
	if r.lim.Refs > 0 && r.count > r.lim.Refs {
		return &LimitError{Msg: fmt.Sprintf("more than %d references", r.lim.Refs)}
	}
	if v, ok := r.cache[ref]; ok {
		return r.write(b, v)
	}
	val, tmpl, err := r.resolve(ref)
	if err != nil {
		return err
	}
	if tmpl && strings.Contains(val, "$") {
		r.stack = append(r.stack, ref)
		var sub strings.Builder
		err := r.expand(val, ref.String(), depth, &sub)
		r.stack = r.stack[:len(r.stack)-1]
		if err != nil {
			return err
		}
		val = sub.String()
	}
	r.cache[ref] = val
	return r.write(b, val)
}

// IsRenderError reports whether err came from the template or its limits
// (as opposed to the resolver).
func IsRenderError(err error) bool {
	var se *SyntaxError
	var ce *CycleError
	var le *LimitError
	return errors.As(err, &se) || errors.As(err, &ce) || errors.As(err, &le)
}
