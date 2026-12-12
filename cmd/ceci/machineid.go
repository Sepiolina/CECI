package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// machineHash is what `ceci enroll` sends with a fleet token (RFC-005
// section 9.1): a SHA-256 of the machine id, never the raw id. The server
// hashes it again with the project, so the stored value differs per
// project. override replaces the system's id (cloned images, containers).
func machineHash(override string) (string, error) {
	id := strings.TrimSpace(override)
	if id == "" {
		var err error
		if id, err = systemMachineID(); err != nil {
			return "", err
		}
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) < 8 {
		return "", errors.New("the machine id is too short; pass --machine-id")
	}
	sum := sha256.Sum256([]byte("ceci-machine-id-v1\x00" + id))
	return hex.EncodeToString(sum[:]), nil
}
