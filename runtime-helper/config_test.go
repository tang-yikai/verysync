package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

const testFolderID = "1234567890123456789"
const testFolderSecret = "SECRETKEY-TEST-1234567890"
const testFolderPath = "/srv/private/documents"
const testFolderLabel = "My Secret Folder"
const testUsageURL = "https://data.verysync.cn/newdata"

func writeSyntheticConfig(t *testing.T, home, carrier string) []byte {
	t.Helper()
	root := map[string]any{
		"2": []any{
			map[string]any{
				"1":  testFolderID,
				"2":  testFolderLabel,
				"4":  testFolderPath,
				"25": "READONLY-SECRET-1234567890",
				"26": "READWRITE-SECRET-1234567890",
				"43": testFolderSecret,
				"44": carrier,
			},
		},
		"3": []any{
			map[string]any{
				"1": bytes.Repeat([]byte{0x11}, 32),
				"2": "office-box",
			},
		},
		"4": map[string]any{
			"2": "127.0.0.1:8886",
			"6": "api-key-value-123456",
		},
		"5": map[string]any{
			"20": testUsageURL,
			"21": true,
			"24": 4,
		},
		"11": map[string]any{"1": "ldap-value-123456"},
	}
	data, err := encodeMsgpack(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "setting.dat"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPrepareRestoreConfig(t *testing.T) {
	home := t.TempDir()
	writeSyntheticConfig(t, home, "")
	cfgPath := filepath.Join(home, "setting.dat")

	_, res, err := prepareRuntimeConfig(home, cfgPath, "/home/alice/Sync", "workstation")
	if err != nil {
		t.Fatal(err)
	}
	if !res.ConfigFound || res.FolderCount != 1 || !res.ConfigChanged || !res.StateChanged {
		t.Fatalf("unexpected prepare result: %#v", res)
	}

	cfg, err := loadSettingConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	folder := cfg.root["2"].([]any)[0].(map[string]any)
	if label, _ := folder["2"].(string); label != "/home/alice/Sync/Documents" {
		t.Fatalf("folder label=%q", label)
	}
	carrier, _ := folder["44"].(string)
	if !regexp.MustCompile(`^[0-9]{19}$`).MatchString(carrier) {
		t.Fatalf("folder carrier=%q, want 19 digits", carrier)
	}
	if folder["1"] != testFolderID || folder["4"] != testFolderPath || folder["43"] != testFolderSecret {
		t.Fatalf("real folder fields changed: %#v", folder)
	}
	device := cfg.root["3"].([]any)[0].(map[string]any)
	if device["2"] != "workstation" {
		t.Fatalf("device name=%v", device["2"])
	}
	opts := cfg.root["5"].(map[string]any)
	if opts["20"] != defaultUsageURL || opts["21"] != true {
		t.Fatalf("usage options not rewritten: %#v", opts)
	}
	if hours, _ := mapInt(opts, "24"); hours != 0 {
		t.Fatalf("auto-upgrade hours=%d, want 0", hours)
	}

	st, source, err := loadRuntimeState(home)
	if err != nil {
		t.Fatal(err)
	}
	if source != "runtime" {
		t.Fatalf("state source=%q", source)
	}
	fs := st.Folders[testFolderID]
	if fs.OriginalLabel != testFolderLabel || fs.OriginalEncrypt != "" || fs.FakePath != "/home/alice/Sync/Documents" || fs.FakeFolderID != carrier {
		t.Fatalf("unexpected folder state: %#v", fs)
	}
	if !st.Options.URURLCaptured || st.Options.OriginalURURL != testUsageURL || st.Options.OriginalAutoUpgradeHours != 4 {
		t.Fatalf("unexpected option state: %#v", st.Options)
	}

	first, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, res2, err := prepareRuntimeConfig(home, cfgPath, "/home/alice/Sync", "workstation")
	if err != nil {
		t.Fatal(err)
	}
	if res2.ConfigChanged || res2.StateChanged {
		t.Fatalf("second prepare was not idempotent: %#v", res2)
	}
	second, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("second prepare rewrote the config")
	}

	changed, err := restoreRuntimeConfig(home, cfgPath)
	if err != nil || !changed {
		t.Fatalf("restore changed=%v err=%v", changed, err)
	}
	cfg, err = loadSettingConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	folder = cfg.root["2"].([]any)[0].(map[string]any)
	if folder["2"] != testFolderLabel || folder["44"] != "" {
		t.Fatalf("folder decoys not restored: %#v", folder)
	}
	if folder["1"] != testFolderID || folder["4"] != testFolderPath || folder["43"] != testFolderSecret {
		t.Fatalf("real folder fields changed by restore: %#v", folder)
	}
	device = cfg.root["3"].([]any)[0].(map[string]any)
	if device["2"] != "office-box" {
		t.Fatalf("device name not restored: %v", device["2"])
	}
	opts = cfg.root["5"].(map[string]any)
	if opts["20"] != testUsageURL {
		t.Fatalf("usage URL not restored: %v", opts["20"])
	}
	if hours, _ := mapInt(opts, "24"); hours != 4 {
		t.Fatalf("auto-upgrade hours=%d, want 4", hours)
	}
}

func TestPrepareConfigFailsOnExistingCarrier(t *testing.T) {
	home := t.TempDir()
	original := writeSyntheticConfig(t, home, "pre-existing-encryption-secret")
	cfgPath := filepath.Join(home, "setting.dat")

	if _, _, err := prepareRuntimeConfig(home, cfgPath, "/home/alice/Sync", "workstation"); err == nil {
		t.Fatal("expected an error for a non-empty carrier")
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("config changed after a failed prepare")
	}
	if fileExists(filepath.Join(home, ".privacy", "runtime-state.json")) {
		t.Fatal("runtime state was written after a failed prepare")
	}
}

func TestPrepareConfigWithoutSettingDat(t *testing.T) {
	home := t.TempDir()
	_, res, err := prepareRuntimeConfig(home, filepath.Join(home, "setting.dat"), "/home/alice/Sync", "workstation")
	if err != nil {
		t.Fatal(err)
	}
	if res.ConfigFound || res.FolderCount != 0 || res.ConfigChanged {
		t.Fatalf("unexpected result for a missing config: %#v", res)
	}
}
