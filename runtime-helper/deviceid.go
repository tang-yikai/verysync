package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/pem"
	"os"
	"strings"
)

const deviceAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// formatDeviceID reproduces the Syncthing/Verysync device-id spelling:
// base32 of the 32 raw bytes, four 13-character groups with one Luhn-style
// check character each, then eight groups of seven characters separated by '-'.
func formatDeviceID(raw []byte) string {
	if len(raw) != 32 {
		return ""
	}
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	if len(b32) != 52 {
		return ""
	}
	var groups []string
	for i := 0; i < len(b32); i += 13 {
		groups = append(groups, b32[i:i+13])
	}
	var withChecks strings.Builder
	for _, g := range groups {
		factor := 1
		total := 0
		for i := len(g) - 1; i >= 0; i-- {
			idx := strings.IndexByte(deviceAlphabet, g[i])
			if idx < 0 {
				return ""
			}
			add := idx * factor
			total += add/32 + add%32
			if factor == 1 {
				factor = 2
			} else {
				factor = 1
			}
		}
		withChecks.WriteString(g)
		withChecks.WriteByte(deviceAlphabet[(32-(total%32))%32])
	}
	s := withChecks.String()
	var out []string
	for i := 0; i < len(s); i += 7 {
		out = append(out, s[i:i+7])
	}
	return strings.Join(out, "-")
}

// deviceIDFromCert returns SHA256(DER certificate) and its formatted spelling.
func deviceIDFromCert(home string) ([]byte, string, error) {
	raw, err := os.ReadFile(home + "/cert.pem")
	if err != nil {
		return nil, "", err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, "", os.ErrInvalid
	}
	sum := sha256.Sum256(block.Bytes)
	return sum[:], formatDeviceID(sum[:]), nil
}
