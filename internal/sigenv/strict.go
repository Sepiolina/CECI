package sigenv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// DecodeStrict is the strict JSON decoding used for envelopes and trust
// files, for payloads that need the same guarantees (such as licenses).
func DecodeStrict(b []byte, v any) error { return decodeStrict(b, v) }

// decodeStrict decodes exactly one JSON object from b into v. It refuses a
// byte order mark, duplicate object keys at any depth (also when they differ
// only in case), keys that are not spelled exactly as v's fields (encoding/json
// would otherwise match "Context" to "context"), unknown fields and anything
// after the object, so that two parsers can never disagree about what a
// signed file says.
func decodeStrict(b []byte, v any) error {
	if bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		return errors.New("byte order mark not allowed")
	}
	if err := checkNoDuplicateKeys(b); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON object")
	}
	// Every key in the input must exist with exactly that spelling in v's own
	// JSON form.
	ref, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var in, want any
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	if err := json.Unmarshal(ref, &want); err != nil {
		return err
	}
	return exactKeys(in, want, "")
}

func exactKeys(in, want any, path string) error {
	switch iv := in.(type) {
	case map[string]any:
		wv, _ := want.(map[string]any)
		for k, child := range iv {
			wc, ok := wv[k]
			if !ok {
				return fmt.Errorf("unexpected key %q at %s", k, pathOr(path))
			}
			if err := exactKeys(child, wc, path+"/"+k); err != nil {
				return err
			}
		}
	case []any:
		wv, _ := want.([]any)
		for i, child := range iv {
			var wc any
			if i < len(wv) {
				wc = wv[i]
			}
			if err := exactKeys(child, wc, fmt.Sprintf("%s/%d", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func pathOr(p string) string {
	if p == "" {
		return "the top level"
	}
	return p
}

// checkNoDuplicateKeys walks every JSON object in b and fails on a repeated key.
func checkNoDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				fold := strings.ToLower(k)
				if seen[fold] {
					return fmt.Errorf("duplicate JSON key %q", k)
				}
				seen[fold] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // closing delimiter
		return err
	}
	return walk()
}
