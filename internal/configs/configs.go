// Package configs parses config files (dotenv, JSON, YAML, TOML, text), flattens
// them to key/value pairs for comparison, detects secrets and renders outputs.
package configs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

var Formats = []string{"dotenv", "json", "yaml", "toml", "text"}

func ValidFormat(f string) bool {
	for _, x := range Formats {
		if x == f {
			return true
		}
	}
	return false
}

// GuessFormat picks a format from a file name.
func GuessFormat(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.HasSuffix(n, ".json"):
		return "json"
	case strings.HasSuffix(n, ".yaml"), strings.HasSuffix(n, ".yml"):
		return "yaml"
	case strings.HasSuffix(n, ".toml"):
		return "toml"
	case strings.HasSuffix(n, ".env"), strings.HasPrefix(n, ".env"), strings.HasSuffix(n, ".dotenv"):
		return "dotenv"
	}
	return "text"
}

// Parse parses content into a tree (map/slice/scalars). For text format the
// result is nil and no error.
func Parse(format string, content []byte) (any, error) {
	switch format {
	case "dotenv":
		m, err := ParseDotenv(content)
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out, nil
	case "json":
		var v any
		if len(bytes.TrimSpace(content)) == 0 {
			return map[string]any{}, nil
		}
		dec := json.NewDecoder(bytes.NewReader(content))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		return v, nil
	case "yaml":
		var v any
		if err := yaml.Unmarshal(content, &v); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		if v == nil {
			v = map[string]any{}
		}
		return v, nil
	case "toml":
		var v map[string]any
		if err := toml.Unmarshal(content, &v); err != nil {
			return nil, fmt.Errorf("invalid TOML: %w", err)
		}
		return v, nil
	case "text":
		return nil, nil
	}
	return nil, fmt.Errorf("unknown format %q", format)
}

var dotenvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]*$`)

// ParseDotenv parses KEY=value lines. Supports comments, "export ", single
// quotes (literal), double quotes (with \n \t \" \\ escapes, may span lines).
func ParseDotenv(content []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=value", lineNo)
		}
		k = strings.TrimSpace(k)
		if !dotenvKey.MatchString(k) {
			return nil, fmt.Errorf("line %d: invalid key %q", lineNo, k)
		}
		v = strings.TrimLeft(v, " \t")
		switch {
		case strings.HasPrefix(v, `"`):
			body := v[1:]
			for !closedDouble(body) {
				if !sc.Scan() {
					return nil, fmt.Errorf("line %d: unterminated double quote", lineNo)
				}
				lineNo++
				body += "\n" + sc.Text()
			}
			end := closingDouble(body)
			out[k] = unescapeDouble(body[:end])
		case strings.HasPrefix(v, `'`):
			end := strings.Index(v[1:], `'`)
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated single quote", lineNo)
			}
			out[k] = v[1 : end+1]
		default:
			if i := strings.Index(v, " #"); i >= 0 {
				v = v[:i]
			}
			out[k] = strings.TrimSpace(v)
		}
	}
	return out, sc.Err()
}

func closingDouble(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func closedDouble(s string) bool { return closingDouble(s) >= 0 }

func unescapeDouble(s string) string {
	r := strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r", `\"`, `"`, `\\`, `\`)
	return r.Replace(s)
}

// Flatten turns a tree into dotted keys with string values ("db.hosts[0]").
func Flatten(tree any) map[string]string {
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			if len(t) == 0 && prefix != "" {
				out[prefix] = "{}"
			}
			for k, c := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, c)
			}
		case []any:
			if len(t) == 0 && prefix != "" {
				out[prefix] = "[]"
			}
			for i, c := range t {
				walk(fmt.Sprintf("%s[%d]", prefix, i), c)
			}
		case nil:
			out[prefix] = "null"
		case string:
			out[prefix] = t
		default:
			out[prefix] = fmt.Sprint(t)
		}
	}
	walk("", normalize(tree))
	return out
}

// normalize converts yaml's map[any]any etc. into map[string]any.
func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, c := range t {
			m[k] = normalize(c)
		}
		return m
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, c := range t {
			m[fmt.Sprint(k)] = normalize(c)
		}
		return m
	case []any:
		for i := range t {
			t[i] = normalize(t[i])
		}
		return t
	}
	return v
}

var secretKeyRe = regexp.MustCompile(`(?i)(secret|passw(or)?d|passwd|pwd|token|api[_.-]?key|private[_.-]?key|credential|auth[_.-]?key|access[_.-]?key|signing[_.-]?key|_key$|\.key$|^key$|dsn|cookie)`)
var urlWithPassword = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)

// IsSecret reports whether a key/value pair should be masked.
func IsSecret(key, value string, explicit []string) bool {
	for _, e := range explicit {
		if strings.EqualFold(e, key) {
			return true
		}
	}
	return secretKeyRe.MatchString(key) || urlWithPassword.MatchString(value)
}

// Render converts parsed content to another output format.
//   - raw:    original content
//   - json:   the tree as JSON (dotenv becomes a flat object)
//   - yaml:   the tree as YAML
//   - dotenv: flattened keys, upper-cased with "_" (db.url -> DB_URL), quoted
//   - export: like dotenv but each line starts with "export "
func Render(format, out string, content []byte) ([]byte, string, error) {
	if out == "" || out == "raw" {
		return content, contentType(format), nil
	}
	if format == "text" {
		return nil, "", errors.New("text configs can only be returned raw")
	}
	tree, err := Parse(format, content)
	if err != nil {
		return nil, "", err
	}
	tree = normalize(tree)
	switch out {
	case "json":
		b, err := json.MarshalIndent(tree, "", "  ")
		return append(b, '\n'), "application/json", err
	case "yaml":
		b, err := yaml.Marshal(tree)
		return b, "application/yaml", err
	case "dotenv", "export":
		flat := Flatten(tree)
		keys := make([]string, 0, len(flat))
		for k := range flat {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var buf bytes.Buffer
		for _, k := range keys {
			if out == "export" {
				buf.WriteString("export ")
			}
			fmt.Fprintf(&buf, "%s=%s\n", EnvKey(k, format), shellQuote(flat[k]))
		}
		return buf.Bytes(), "text/plain; charset=utf-8", nil
	}
	return nil, "", fmt.Errorf("unknown output format %q (raw, json, yaml, dotenv, export)", out)
}

var nonEnv = regexp.MustCompile(`[^A-Za-z0-9_]+`)

// EnvKey converts a flattened key to an environment variable name.
func EnvKey(k, format string) string {
	if format == "dotenv" {
		return k
	}
	k = nonEnv.ReplaceAllString(k, "_")
	return strings.ToUpper(strings.Trim(k, "_"))
}

func shellQuote(s string) string {
	if s == "" {
		return `""`
	}
	if regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=-]+$`).MatchString(s) {
		return s
	}
	return strconv.Quote(s)
}

func contentType(format string) string {
	switch format {
	case "json":
		return "application/json"
	case "yaml":
		return "application/yaml"
	case "toml":
		return "application/toml"
	}
	return "text/plain; charset=utf-8"
}
