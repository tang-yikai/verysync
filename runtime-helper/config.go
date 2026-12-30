package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const (
	runtimeStateDir     = ".privacy"
	runtimeStateFile    = "runtime-state.json"
	pythonStateFile     = "state.json"
	runtimeConfigBackup = "setting.dat.runtime-original"
	runtimeStateVersion = 1
)

var fakeFolderNames = []string{
	"Documents", "Photos", "Work", "Backup", "Archive", "Media", "Projects", "Files",
}

var fakePersonaBases = []string{
	"Alice", "Bob", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel",
	"India", "Juliet", "Kilo", "Lima", "Mike", "November", "Oscar", "Papa",
	"Quebec", "Romeo", "Sierra", "Tango", "Uniform", "Victor", "Whiskey",
	"Xray", "Yankee", "Zulu",
}

const fakePersonaSuffixAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomFakePersona() (string, error) {
	baseIndex, err := rand.Int(rand.Reader, big.NewInt(int64(len(fakePersonaBases))))
	if err != nil {
		return "", err
	}
	base := fakePersonaBases[baseIndex.Int64()]
	suffix := make([]byte, 3)
	for i := range suffix {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(fakePersonaSuffixAlphabet))))
		if err != nil {
			return "", err
		}
		suffix[i] = fakePersonaSuffixAlphabet[n.Int64()]
	}
	return base + "-" + string(suffix), nil
}

func fakePathPrefixForPersona(persona string) string {
	return "/home/" + persona + "/Sync"
}

func inferFakePathPrefix(folders map[string]FolderState) string {
	prefix := ""
	for _, fs := range folders {
		if fs.FakePath == "" {
			continue
		}
		p := filepath.Dir(fs.FakePath)
		if prefix == "" {
			prefix = p
			continue
		}
		if p != prefix {
			return ""
		}
	}
	return prefix
}

func rebaseFakePath(oldFake, newPrefix string) string {
	if oldFake == "" {
		return ""
	}
	if newPrefix == "" {
		return oldFake
	}
	if oldFake == newPrefix || strings.HasPrefix(oldFake, newPrefix+"/") {
		return oldFake
	}
	base := filepath.Base(oldFake)
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = fakeFolderNames[0]
	}
	return strings.TrimRight(newPrefix, "/") + "/" + base
}

func cloneFolderStates(in map[string]FolderState) map[string]FolderState {
	out := make(map[string]FolderState, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type FolderState struct {
	OriginalLabel   string `json:"original_label"`
	OriginalEncrypt string `json:"original_encrypt"`
	FakePath        string `json:"fake_path"`
	FakeFolderID    string `json:"fake_folder_id"`
}

type DeviceState struct {
	OriginalName string `json:"original_name"`
	FakeName     string `json:"fake_name"`
}

type OptionsState struct {
	URURLCaptured                   bool   `json:"ur_url_captured"`
	OriginalURURL                   string `json:"original_ur_url"`
	OriginalURURLPresent            bool   `json:"original_ur_url_present"`
	URPostInsecurelyCaptured        bool   `json:"ur_post_insecurely_captured"`
	OriginalURPostInsecurely        bool   `json:"original_ur_post_insecurely"`
	OriginalURPostInsecurelyPresent bool   `json:"original_ur_post_insecurely_present"`
	AutoUpgradeCaptured             bool   `json:"auto_upgrade_captured"`
	OriginalAutoUpgradeHours        int    `json:"original_auto_upgrade_hours"`
	OriginalAutoUpgradePresent      bool   `json:"original_auto_upgrade_present"`
}

type RuntimeState struct {
	Version        int                    `json:"version"`
	FakePersona    string                 `json:"fake_persona,omitempty"`
	FakePathPrefix string                 `json:"fake_path_prefix,omitempty"`
	Device         DeviceState            `json:"device"`
	Folders        map[string]FolderState `json:"folders"`
	Options        OptionsState           `json:"options"`
}

type settingConfig struct {
	path string
	raw  []byte
	root map[string]any
}

type prepareResult struct {
	ConfigFound   bool
	ConfigChanged bool
	StateChanged  bool
	StateSource   string
	FolderCount   int
}

// pythonRuntimeState mirrors the JSON written by vsprivacy.py. It is used as a
// seed so a home prepared by the full Python workflow does not get double
// decoyed or lose its recorded originals.
type pythonRuntimeState struct {
	Folders map[string]FolderState `json:"folders"`
	Device  DeviceState            `json:"device"`
	Usage   struct {
		OriginalURURL                   *string `json:"original_ur_url"`
		OriginalURURLPresent            *bool   `json:"original_ur_url_present"`
		OriginalURPostInsecurely        *bool   `json:"original_ur_post_insecurely"`
		OriginalURPostInsecurelyPresent *bool   `json:"original_ur_post_insecurely_present"`
	} `json:"usage"`
	AutoUpgrade struct {
		Disabled        bool  `json:"disabled"`
		OriginalHours   *int  `json:"original_hours"`
		OriginalPresent *bool `json:"original_present"`
	} `json:"auto_upgrade"`
}

func newRuntimeState() *RuntimeState {
	return &RuntimeState{Version: runtimeStateVersion, Folders: make(map[string]FolderState)}
}

func normalizeRuntimeState(st *RuntimeState) {
	if st.Version == 0 {
		st.Version = runtimeStateVersion
	}
	if st.Folders == nil {
		st.Folders = make(map[string]FolderState)
	}
}

func loadRuntimeState(home string) (*RuntimeState, string, error) {
	rtPath := filepath.Join(home, runtimeStateDir, runtimeStateFile)
	if data, err := os.ReadFile(rtPath); err == nil {
		var st RuntimeState
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, "", fmt.Errorf("decode runtime state: %w", err)
		}
		normalizeRuntimeState(&st)
		return &st, "runtime", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read runtime state: %w", err)
	}
	pyPath := filepath.Join(home, runtimeStateDir, pythonStateFile)
	if data, err := os.ReadFile(pyPath); err == nil {
		var py pythonRuntimeState
		if err := json.Unmarshal(data, &py); err != nil {
			return nil, "", fmt.Errorf("decode python state: %w", err)
		}
		st := newRuntimeState()
		if py.Folders != nil {
			st.Folders = py.Folders
		}
		st.Device = py.Device
		if py.Usage.OriginalURURLPresent != nil {
			st.Options.URURLCaptured = true
			st.Options.OriginalURURLPresent = *py.Usage.OriginalURURLPresent
			if py.Usage.OriginalURURL != nil {
				st.Options.OriginalURURL = *py.Usage.OriginalURURL
			}
		} else if py.Usage.OriginalURURL != nil {
			st.Options.URURLCaptured = true
			st.Options.OriginalURURLPresent = true
			st.Options.OriginalURURL = *py.Usage.OriginalURURL
		}
		if py.Usage.OriginalURPostInsecurelyPresent != nil {
			st.Options.URPostInsecurelyCaptured = true
			st.Options.OriginalURPostInsecurelyPresent = *py.Usage.OriginalURPostInsecurelyPresent
			if py.Usage.OriginalURPostInsecurely != nil {
				st.Options.OriginalURPostInsecurely = *py.Usage.OriginalURPostInsecurely
			}
		} else if py.Usage.OriginalURPostInsecurely != nil {
			st.Options.URPostInsecurelyCaptured = true
			st.Options.OriginalURPostInsecurelyPresent = true
			st.Options.OriginalURPostInsecurely = *py.Usage.OriginalURPostInsecurely
		}
		if py.AutoUpgrade.OriginalPresent != nil {
			st.Options.AutoUpgradeCaptured = true
			st.Options.OriginalAutoUpgradePresent = *py.AutoUpgrade.OriginalPresent
			if py.AutoUpgrade.OriginalHours != nil {
				st.Options.OriginalAutoUpgradeHours = *py.AutoUpgrade.OriginalHours
			}
		} else if py.AutoUpgrade.OriginalHours != nil {
			st.Options.AutoUpgradeCaptured = true
			st.Options.OriginalAutoUpgradePresent = true
			st.Options.OriginalAutoUpgradeHours = *py.AutoUpgrade.OriginalHours
		}
		normalizeRuntimeState(st)
		return st, "python", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read python state: %w", err)
	}
	return newRuntimeState(), "new", nil
}

func saveRuntimeState(home string, st *RuntimeState) error {
	normalizeRuntimeState(st)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(filepath.Join(home, runtimeStateDir, runtimeStateFile), data, 0o600)
}

func loadSettingConfig(path string) (*settingConfig, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoded, err := decodeMsgpack(raw)
	if err != nil {
		return nil, err
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("setting.dat top level is %T, want map", decoded)
	}
	return &settingConfig{path: path, raw: raw, root: root}, nil
}

func writeSettingConfig(cfg *settingConfig) error {
	data, err := encodeMsgpack(cfg.root)
	if err != nil {
		return err
	}
	return writeFileAtomic(cfg.path, data, 0o600)
}

func backupRuntimeConfig(home string, raw []byte) error {
	dir := filepath.Join(home, runtimeStateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	backup := filepath.Join(dir, runtimeConfigBackup)
	if fileExists(backup) {
		return nil
	}
	return writeFileAtomic(backup, raw, 0o600)
}

func randomFolderID(used map[string]bool) (string, error) {
	base := new(big.Int).SetInt64(1_000_000_000_000_000_000)
	span := new(big.Int).SetInt64(9_000_000_000_000_000_000)
	for i := 0; i < 100; i++ {
		n, err := rand.Int(rand.Reader, span)
		if err != nil {
			return "", err
		}
		n.Add(n, base)
		s := n.String()
		if !used[s] {
			return s, nil
		}
	}
	return "", errors.New("could not generate a unique fake folder id")
}

func fakeFolderPath(prefix string, idx int, realPath string) string {
	name := fakeFolderNames[idx%len(fakeFolderNames)]
	if idx >= len(fakeFolderNames) {
		name = fmt.Sprintf("%s%d", name, idx+1)
	}
	p := strings.TrimRight(prefix, "/") + "/" + name
	if p == realPath {
		p += "-decoy"
	}
	return p
}

func findLocalDevice(root map[string]any, home string) (map[string]any, []byte) {
	devices, _ := root["3"].([]any)
	if len(devices) == 0 {
		return nil, nil
	}
	if id, _, err := deviceIDFromCert(home); err == nil {
		for _, dv := range devices {
			m, ok := dv.(map[string]any)
			if !ok {
				continue
			}
			if raw, ok := m["1"].([]byte); ok && reflect.DeepEqual(raw, id) {
				return m, id
			}
		}
	}
	for _, dv := range devices {
		if m, ok := dv.(map[string]any); ok {
			raw, _ := m["1"].([]byte)
			return m, raw
		}
	}
	return nil, nil
}

func prepareRuntimeConfig(home, configPath string, fakePathPrefix, fakeDeviceName string) (*RuntimeState, prepareResult, error) {
	st, source, err := loadRuntimeState(home)
	if err != nil {
		return nil, prepareResult{}, err
	}
	oldFolders := cloneFolderStates(st.Folders)
	oldDevice := st.Device
	oldOptions := st.Options
	oldPersona := st.FakePersona
	oldPrefix := st.FakePathPrefix
	res := prepareResult{StateSource: source}

	cfg, err := loadSettingConfig(configPath)
	if err != nil {
		return st, res, err
	}
	if cfg == nil {
		return st, res, nil
	}
	res.ConfigFound = true

	configChanged := false
	if st.Version == 0 {
		st.Version = runtimeStateVersion
	}

	// One stable callsign-like persona per host.  It is used for the local
	// device name and the default fake home prefix so peers get distinct
	// names instead of every container advertising the same string.
	if st.FakePersona == "" {
		persona, err := randomFakePersona()
		if err != nil {
			return st, res, fmt.Errorf("generate fake persona: %w", err)
		}
		st.FakePersona = persona
	}

	// Resolve the fake device name.  Empty means "use the persona", except
	// that custom names already stored in state are preserved.
	oldFakeName := st.Device.FakeName
	newFakeName := fakeDeviceName
	if newFakeName == "" {
		if oldFakeName == "" || oldFakeName == legacyFakeDeviceName {
			newFakeName = st.FakePersona
		} else {
			newFakeName = oldFakeName
		}
	}
	st.Device.FakeName = newFakeName

	// Device name.
	localDev, _ := findLocalDevice(cfg.root, home)
	if localDev != nil {
		current, _ := mapString(localDev, "2")
		if current != newFakeName {
			// Do not treat the previous decoy name as the real name during a
			// persona migration.
			if current != st.Device.OriginalName && current != oldFakeName {
				st.Device.OriginalName = current
			}
			localDev["2"] = newFakeName
			configChanged = true
		}
	}

	// Resolve the fake home prefix.  Old state without an explicit prefix is
	// inferred from the stored fake paths; the legacy /home/alice/Sync values
	// are migrated to /home/<persona>/Sync.  Explicit custom prefixes are
	// preserved.  A non-empty CLI/env value overrides and rebases everything.
	inferredPrefix := inferFakePathPrefix(st.Folders)
	oldFakePaths := make(map[string]string, len(st.Folders))
	for fid, fs := range st.Folders {
		if fs.FakePath != "" {
			oldFakePaths[fid] = fs.FakePath
		}
	}
	newPrefix := fakePathPrefix
	if newPrefix == "" {
		switch {
		case oldPrefix == "":
			if inferredPrefix == "" || inferredPrefix == legacyFakePath {
				newPrefix = fakePathPrefixForPersona(st.FakePersona)
			} else {
				newPrefix = inferredPrefix
			}
		case oldPrefix == legacyFakePath:
			newPrefix = fakePathPrefixForPersona(st.FakePersona)
		default:
			newPrefix = oldPrefix
		}
	}
	if newPrefix != oldPrefix {
		// If we merely adopted an already-custom inferred prefix, there is
		// nothing to rebase.
		if !(inferredPrefix != "" && inferredPrefix == newPrefix) {
			for fid, fs := range st.Folders {
				if fs.FakePath == "" {
					continue
				}
				fs.FakePath = rebaseFakePath(fs.FakePath, newPrefix)
				st.Folders[fid] = fs
			}
		}
		st.FakePathPrefix = newPrefix
	}

	// Existing fake ids and real folder ids are used for uniqueness.
	usedIDs := make(map[string]bool)
	if folders, ok := cfg.root["2"].([]any); ok {
		for _, fv := range folders {
			if fm, ok := fv.(map[string]any); ok {
				if fid, ok := mapString(fm, "1"); ok && fid != "" {
					usedIDs[fid] = true
				}
			}
		}
	}
	for _, fs := range st.Folders {
		if fs.FakeFolderID != "" {
			usedIDs[fs.FakeFolderID] = true
		}
	}

	newFolders := make(map[string]FolderState)
	if folders, ok := cfg.root["2"].([]any); ok {
		for idx, fv := range folders {
			fm, ok := fv.(map[string]any)
			if !ok {
				continue
			}
			secretKey, _ := mapString(fm, "43")
			if secretKey == "" {
				continue
			}
			fid, _ := mapString(fm, "1")
			if fid == "" {
				continue
			}
			currentLabel, _ := mapString(fm, "2")
			currentEnc, _ := mapString(fm, "44")
			realPath, _ := mapString(fm, "4")
			existing, hasState := st.Folders[fid]
			if hasState {
				if existing.FakePath == "" || existing.FakeFolderID == "" {
					hasState = false
				}
			}
			if hasState {
				if currentEnc != existing.FakeFolderID {
					if existing.OriginalEncrypt != "" {
						return st, res, fmt.Errorf(
							"folder %s: encryptPasswod is non-empty and no decoy carrier is available; check %s",
							fid, filepath.Join(home, runtimeStateDir, runtimeStateFile))
					}
					if currentEnc != existing.OriginalEncrypt {
						return st, res, fmt.Errorf(
							"folder %s: encryptPasswod changed outside the helper", fid)
					}
				}
				if currentLabel != existing.FakePath && currentLabel != existing.OriginalLabel {
					// During a prefix migration the old decoy path must not be
					// mistaken for a user-chosen real label.
					if oldFake, ok := oldFakePaths[fid]; !ok || currentLabel != oldFake {
						existing.OriginalLabel = currentLabel
					}
				}
				if currentLabel != existing.FakePath {
					fm["2"] = existing.FakePath
					configChanged = true
				}
				if currentEnc != existing.FakeFolderID {
					fm["44"] = existing.FakeFolderID
					configChanged = true
				}
				newFolders[fid] = existing
				continue
			}

			if currentEnc != "" {
				return st, res, fmt.Errorf(
					"folder %s: encryptPasswod is non-empty; refusing to use it as decoy carrier (restore %s instead of deleting .privacy if this folder was previously prepared)",
					fid, filepath.Join(home, runtimeStateDir, runtimeStateFile))
			}
			fakePath := fakeFolderPath(newPrefix, idx, realPath)
			fakeID, err := randomFolderID(usedIDs)
			if err != nil {
				return st, res, err
			}
			usedIDs[fakeID] = true
			fs := FolderState{
				OriginalLabel:   currentLabel,
				OriginalEncrypt: currentEnc,
				FakePath:        fakePath,
				FakeFolderID:    fakeID,
			}
			newFolders[fid] = fs
			fm["2"] = fakePath
			fm["44"] = fakeID
			configChanged = true
		}
	}
	st.Folders = newFolders
	res.FolderCount = len(newFolders)

	// Usage URL, TLS policy, and auto-upgrade interval.
	if opts, ok := cfg.root["5"].(map[string]any); ok {
		curURL, curURLPresent := mapString(opts, "20")
		if !st.Options.URURLCaptured {
			st.Options.URURLCaptured = true
			st.Options.OriginalURURLPresent = curURLPresent
			st.Options.OriginalURURL = curURL
		}
		if curURL != defaultUsageURL {
			opts["20"] = defaultUsageURL
			configChanged = true
		}

		curInsecure, curInsecurePresent := mapBool(opts, "21")
		if !st.Options.URPostInsecurelyCaptured {
			st.Options.URPostInsecurelyCaptured = true
			st.Options.OriginalURPostInsecurelyPresent = curInsecurePresent
			st.Options.OriginalURPostInsecurely = curInsecure
		}
		if !curInsecure {
			opts["21"] = true
			configChanged = true
		}

		curHours, curHoursPresent := mapInt(opts, "24")
		if !st.Options.AutoUpgradeCaptured {
			st.Options.AutoUpgradeCaptured = true
			st.Options.OriginalAutoUpgradePresent = curHoursPresent
			st.Options.OriginalAutoUpgradeHours = curHours
		}
		if curHours != 0 {
			opts["24"] = 0
			configChanged = true
		}
	}

	res.ConfigChanged = configChanged
	stateChanged := source != "runtime" ||
		!reflect.DeepEqual(oldFolders, st.Folders) ||
		oldDevice != st.Device ||
		oldOptions != st.Options ||
		oldPersona != st.FakePersona ||
		oldPrefix != st.FakePathPrefix
	// Persist the state before rewriting the config.  If the config write
	// fails, the next start still knows the intended decoys and originals and
	// can retry without misclassifying an already-written carrier as real.
	if stateChanged {
		if err := saveRuntimeState(home, st); err != nil {
			return st, res, fmt.Errorf("write runtime state: %w", err)
		}
	}
	res.StateChanged = stateChanged

	if configChanged {
		if err := backupRuntimeConfig(home, cfg.raw); err != nil {
			return st, res, fmt.Errorf("backup setting.dat: %w", err)
		}
		if err := writeSettingConfig(cfg); err != nil {
			return st, res, fmt.Errorf("write setting.dat: %w", err)
		}
	}
	return st, res, nil
}

func restoreRuntimeConfig(home, configPath string) (bool, error) {
	st, _, err := loadRuntimeState(home)
	if err != nil {
		return false, err
	}
	cfg, err := loadSettingConfig(configPath)
	if err != nil {
		return false, err
	}
	if cfg == nil {
		return false, errors.New("setting.dat is not present")
	}
	changed := false
	if localDev, _ := findLocalDevice(cfg.root, home); localDev != nil &&
		st.Device.FakeName != "" && st.Device.FakeName == mustString(localDev, "2") {
		localDev["2"] = st.Device.OriginalName
		changed = true
	}
	if folders, ok := cfg.root["2"].([]any); ok {
		for _, fv := range folders {
			fm, ok := fv.(map[string]any)
			if !ok {
				continue
			}
			fid, _ := mapString(fm, "1")
			fs, ok := st.Folders[fid]
			if !ok {
				continue
			}
			if cur, _ := mapString(fm, "2"); cur == fs.FakePath {
				fm["2"] = fs.OriginalLabel
				changed = true
			}
			if cur, _ := mapString(fm, "44"); cur == fs.FakeFolderID {
				fm["44"] = fs.OriginalEncrypt
				changed = true
			}
		}
	}
	if opts, ok := cfg.root["5"].(map[string]any); ok {
		if cur, _ := mapString(opts, "20"); cur == defaultUsageURL {
			if st.Options.URURLCaptured && st.Options.OriginalURURLPresent {
				opts["20"] = st.Options.OriginalURURL
			} else {
				delete(opts, "20")
			}
			changed = true
		}
		if cur, _ := mapBool(opts, "21"); cur {
			if st.Options.URPostInsecurelyCaptured && st.Options.OriginalURPostInsecurelyPresent {
				opts["21"] = st.Options.OriginalURPostInsecurely
			} else {
				delete(opts, "21")
			}
			changed = true
		}
		if cur, _ := mapInt(opts, "24"); cur == 0 {
			if st.Options.AutoUpgradeCaptured && st.Options.OriginalAutoUpgradePresent {
				opts["24"] = st.Options.OriginalAutoUpgradeHours
			} else {
				delete(opts, "24")
			}
			changed = true
		}
	}
	if changed {
		if err := writeSettingConfig(cfg); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func mustString(m map[string]any, key string) string {
	s, _ := mapString(m, key)
	return s
}
