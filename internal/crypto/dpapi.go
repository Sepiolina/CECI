package crypto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Windows DPAPI sealing of the master key (RFC-006 section 3.1). The file is
// one line of text, "ceci-dpapi-v1:<scope>:<base64 blob>", so it can be
// inspected and copied like the plain key file; the blob only opens on the
// machine (scope "machine") or for the account (scope "service") that sealed it.

const dpapiPrefix = "ceci-dpapi-v1:"

// dpapiEntropy ties blobs to this use: another program that unseals with
// DPAPI without it gets nothing.
var dpapiEntropy = []byte("ceci master key v1")

// DPAPI scopes.
const (
	DPAPIMachine = "machine" // any process on this machine
	DPAPIService = "service" // only the account CECI runs as
)

// SealDPAPI seals data (the master key file's text) for scope and returns the
// file content.
func SealDPAPI(data []byte, scope string) ([]byte, error) {
	if scope != DPAPIMachine && scope != DPAPIService {
		return nil, fmt.Errorf("dpapi scope must be %s or %s", DPAPIMachine, DPAPIService)
	}
	blob, err := dpapiProtect(data, scope == DPAPIMachine)
	if err != nil {
		return nil, fmt.Errorf("dpapi seal: %w", err)
	}
	return []byte(dpapiPrefix + scope + ":" + base64.StdEncoding.EncodeToString(blob) + "\n"), nil
}

// UnsealDPAPI opens a file written by SealDPAPI.
func UnsealDPAPI(file []byte) ([]byte, error) {
	scope, blob, err := parseDPAPI(file)
	if err != nil {
		return nil, err
	}
	pt, err := dpapiUnprotect(blob)
	if err != nil {
		return nil, fmt.Errorf("dpapi: the sealed master key does not open here (%s scope: another machine or account?): %w", scope, err)
	}
	return pt, nil
}

// DPAPIScope reports the scope recorded in a sealed file.
func DPAPIScope(file []byte) (string, error) {
	scope, _, err := parseDPAPI(file)
	return scope, err
}

func parseDPAPI(file []byte) (string, []byte, error) {
	s, ok := strings.CutPrefix(strings.TrimSpace(string(file)), dpapiPrefix)
	if !ok {
		return "", nil, errors.New("dpapi: not a sealed CECI master key (it must start with " + dpapiPrefix + ")")
	}
	scope, b64, ok := strings.Cut(s, ":")
	if !ok || (scope != DPAPIMachine && scope != DPAPIService) {
		return "", nil, errors.New("dpapi: malformed sealed master key")
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(blob) == 0 {
		return "", nil, errors.New("dpapi: malformed sealed master key")
	}
	return scope, blob, nil
}
