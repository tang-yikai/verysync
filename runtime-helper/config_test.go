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

func writeSyntheticConfigFields(t *testing.T, home, label, carrier, deviceName string) []byte {
	t.Helper()
	root := map[string]any{
		"2": []any{
			map[string]any{
				"1":  testFolderID,
				"2":  label,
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
				"2": deviceName,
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

func writeSyntheticConfig(t *testing.T, home, carrier string) []byte {
	t.Helper()
	return writeSyntheticConfigFields(t, home, testFolderLabel, carrier, "office-box")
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

func TestPrepareConfigMigratesLegacyPersona(t *testing.T) {
	home := t.TempDir()
	const fakeCarrier = "9876543210987654321"
	const legacyFakeFolderPath = legacyFakePath + "/Documents"
	writeSyntheticConfigFields(t, home, legacyFakeFolderPath, fakeCarrier, legacyFakeDeviceName)

	st := newRuntimeState()
	st.Device = DeviceState{OriginalName: "office-box", FakeName: legacyFakeDeviceName}
	st.Folders[testFolderID] = FolderState{
		OriginalLabel:   testFolderLabel,
		OriginalEncrypt: "",
		FakePath:        legacyFakeFolderPath,
		FakeFolderID:    fakeCarrier,
	}
	if err := saveRuntimeState(home, st); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(home, "setting.dat")
	_, res, err := prepareRuntimeConfig(home, cfgPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.ConfigChanged || !res.StateChanged {
		t.Fatalf("legacy persona was not migrated: %#v", res)
	}

	st2, source, err := loadRuntimeState(home)
	if err != nil {
		t.Fatal(err)
	}
	if source != "runtime" {
		t.Fatalf("state source=%q", source)
	}
	if !regexp.MustCompile(`^[A-Za-z]+-[A-HJ-NP-Z2-9]{3}$`).MatchString(st2.FakePersona) {
		t.Fatalf("unexpected fake persona %q", st2.FakePersona)
	}
	if st2.Device.FakeName != st2.FakePersona {
		t.Fatalf("device fake name=%q, persona=%q", st2.Device.FakeName, st2.FakePersona)
	}
	if st2.Device.OriginalName != "office-box" {
		t.Fatalf("original device name=%q", st2.Device.OriginalName)
	}
	wantPrefix := fakePathPrefixForPersona(st2.FakePersona)
	if st2.FakePathPrefix != wantPrefix {
		t.Fatalf("fake path prefix=%q, want %q", st2.FakePathPrefix, wantPrefix)
	}
	fs := st2.Folders[testFolderID]
	if fs.FakePath != wantPrefix+"/Documents" {
		t.Fatalf("fake folder path=%q", fs.FakePath)
	}
	if fs.OriginalLabel != testFolderLabel || fs.FakeFolderID != fakeCarrier {
		t.Fatalf("folder originals changed: %#v", fs)
	}

	cfg, err := loadSettingConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	folder := cfg.root["2"].([]any)[0].(map[string]any)
	if folder["2"] != fs.FakePath {
		t.Fatalf("config label=%v, want %q", folder["2"], fs.FakePath)
	}
	if folder["44"] != fakeCarrier {
		t.Fatalf("carrier changed: %v", folder["44"])
	}
	device := cfg.root["3"].([]any)[0].(map[string]any)
	if device["2"] != st2.FakePersona {
		t.Fatalf("config device name=%v, want %q", device["2"], st2.FakePersona)
	}

	_, res2, err := prepareRuntimeConfig(home, cfgPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res2.ConfigChanged || res2.StateChanged {
		t.Fatalf("second prepare was not idempotent after migration: %#v", res2)
	}
}

func TestPrepareConfigPreservesCustomNames(t *testing.T) {
	home := t.TempDir()
	const fakeCarrier = "9876543210987654321"
	const customDevice = "my-node"
	const customPrefix = "/srv/fake-home"
	writeSyntheticConfigFields(t, home, customPrefix+"/Documents", fakeCarrier, customDevice)

	st := newRuntimeState()
	st.FakePathPrefix = customPrefix
	st.Device = DeviceState{OriginalName: "office-box", FakeName: customDevice}
	st.Folders[testFolderID] = FolderState{
		OriginalLabel:   testFolderLabel,
		OriginalEncrypt: "",
		FakePath:        customPrefix + "/Documents",
		FakeFolderID:    fakeCarrier,
	}
	if err := saveRuntimeState(home, st); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(home, "setting.dat")
	if _, _, err := prepareRuntimeConfig(home, cfgPath, "", ""); err != nil {
		t.Fatal(err)
	}
	st2, _, err := loadRuntimeState(home)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Device.FakeName != customDevice || st2.FakePathPrefix != customPrefix {
		t.Fatalf("custom names were overwritten: device=%q prefix=%q", st2.Device.FakeName, st2.FakePathPrefix)
	}
	cfg, err := loadSettingConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	folder := cfg.root["2"].([]any)[0].(map[string]any)
	if folder["2"] != customPrefix+"/Documents" {
		t.Fatalf("custom folder label overwritten: %v", folder["2"])
	}
	device := cfg.root["3"].([]any)[0].(map[string]any)
	if device["2"] != customDevice {
		t.Fatalf("custom device name overwritten: %v", device["2"])
	}
}

func TestPrepareConfigExplicitNamesOverride(t *testing.T) {
	home := t.TempDir()
	writeSyntheticConfig(t, home, "")
	cfgPath := filepath.Join(home, "setting.dat")
	if _, _, err := prepareRuntimeConfig(home, cfgPath, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareRuntimeConfig(home, cfgPath, "/srv/explicit", "explicit-node"); err != nil {
		t.Fatal(err)
	}
	st, _, err := loadRuntimeState(home)
	if err != nil {
		t.Fatal(err)
	}
	if st.Device.FakeName != "explicit-node" || st.FakePathPrefix != "/srv/explicit" {
		t.Fatalf("explicit names not applied: device=%q prefix=%q", st.Device.FakeName, st.FakePathPrefix)
	}
	if st.Folders[testFolderID].FakePath != "/srv/explicit/Documents" {
		t.Fatalf("folder fake path not rebased: %q", st.Folders[testFolderID].FakePath)
	}
	_, res, err := prepareRuntimeConfig(home, cfgPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.ConfigChanged || res.StateChanged {
		t.Fatalf("explicit names were not preserved: %#v", res)
	}
}

func TestRebaseFakePath(t *testing.T) {
	cases := []struct {
		old  string
		pre  string
		want string
	}{
		{"/home/alice/Sync/Documents", "/home/Alice-7K2/Sync", "/home/Alice-7K2/Sync/Documents"},
		{"/home/Alice-7K2/Sync/Documents", "/home/Alice-7K2/Sync", "/home/Alice-7K2/Sync/Documents"},
		{"", "/home/Alice-7K2/Sync", ""},
	}
	for _, tc := range cases {
		if got := rebaseFakePath(tc.old, tc.pre); got != tc.want {
			t.Fatalf("rebaseFakePath(%q, %q)=%q, want %q", tc.old, tc.pre, got, tc.want)
		}
	}
}
