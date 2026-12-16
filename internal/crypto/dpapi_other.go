//go:build !windows

package crypto

import "errors"

// DPAPIAvailable reports whether this build can seal with DPAPI.
const DPAPIAvailable = false

var errNoDPAPI = errors.New("dpapi: sealing with DPAPI is only available on Windows (use cred: with systemd-creds on Linux)")

func dpapiProtect([]byte, bool) ([]byte, error) { return nil, errNoDPAPI }
func dpapiUnprotect([]byte) ([]byte, error)     { return nil, errNoDPAPI }
