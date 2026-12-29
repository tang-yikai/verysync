package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type replacement struct {
	old string
	new string
}

type sanitizer struct {
	repls         []replacement
	knownPatterns []*regexp.Regexp
	archiveDir    string
}

var (
	reDeviceID = regexp.MustCompile(`\b[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}\b`)
	reHex64    = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	reBase32   = regexp.MustCompile(`\b[A-Z2-7]{32,}\b`)
	reLongNum  = regexp.MustCompile(`\b[0-9]{12,}\b`)
	reUser     = regexp.MustCompile(`\buser=[^\s]+`)
	reHost     = regexp.MustCompile(`\bhost=[^\s]+`)
	reAbsPath  = regexp.MustCompile(`(^|[\s(\[{"'=,;<>])(/[^\s)\]}"'<>,;]+)`)
	reFileLine = regexp.MustCompile(`^(\s*)(\S.*):(\d+)( \+0x[0-9a-fA-F]+)?\s*$`)
)

func addReplacement(repl map[string]string, old, new string, min int) {
	if len(old) < min || old == "" {
		return
	}
	if _, exists := repl[old]; !exists {
		repl[old] = new
	}
}

func addDeviceIdentifier(repl map[string]string, raw []byte, name string) {
	if len(raw) == 32 {
		full := formatDeviceID(raw)
		if full != "" {
			addReplacement(repl, full, "<device-id>", 8)
			if short := strings.Split(full, "-")[0]; len(short) >= 4 {
				addReplacement(repl, short, "<device-id>", 4)
			}
		}
	}
	if len(name) >= 4 {
		addReplacement(repl, name, "<device-name>", 4)
	}
}

func addFolderValues(repl map[string]string, paths map[string]bool, fm map[string]any) {
	if fid, ok := mapString(fm, "1"); ok {
		addReplacement(repl, fid, "<folder-id>", 4)
	}
	if label, ok := mapString(fm, "2"); ok && len(label) >= 4 {
		if strings.ContainsAny(label, "/\\") {
			paths[label] = true
		} else {
			addReplacement(repl, label, "<folder-label>", 4)
		}
	}
	if p, ok := mapString(fm, "4"); ok && len(p) >= 4 && !strings.ContainsAny(p, "\r\n") {
		paths[p] = true
	}
	for _, key := range []string{"25", "26", "43", "44"} {
		if v, ok := mapString(fm, key); ok && len(v) >= 8 {
			addReplacement(repl, v, "<secret>", 8)
		}
	}
	if tags, ok := fm["41"].([]any); ok {
		for _, tv := range tags {
			if s, ok := tv.(string); ok && len(s) >= 4 {
				addReplacement(repl, s, "<tag>", 4)
			}
		}
	}
	if devs, ok := fm["6"].([]any); ok {
		for _, dv := range devs {
			dm, ok := dv.(map[string]any)
			if !ok {
				continue
			}
			if raw, ok := dm["1"].([]byte); ok {
				addDeviceIdentifier(repl, raw, "")
			}
		}
	}
}

func newSanitizer(home, configPath, dataDir string) (*sanitizer, error) {
	repl := make(map[string]string)
	paths := make(map[string]bool)
	addPath := func(p string) {
		if len(p) >= 4 && !strings.ContainsAny(p, "\r\n") {
			paths[p] = true
		}
	}

	if host, err := os.Hostname(); err == nil {
		addReplacement(repl, host, "<hostname>", 4)
	}
	addPath(home)

	if raw, full, err := deviceIDFromCert(home); err == nil {
		addDeviceIdentifier(repl, raw, "")
		if full != "" {
			addReplacement(repl, full, "<device-id>", 8)
		}
	}

	st, _, err := loadRuntimeState(home)
	if err != nil {
		return nil, err
	}
	if st != nil {
		for fid, fs := range st.Folders {
			addReplacement(repl, fid, "<folder-id>", 4)
			if fs.OriginalLabel != "" {
				if strings.ContainsAny(fs.OriginalLabel, "/\\") {
					addPath(fs.OriginalLabel)
				} else {
					addReplacement(repl, fs.OriginalLabel, "<folder-label>", 4)
				}
			}
			if fs.OriginalEncrypt != "" {
				addReplacement(repl, fs.OriginalEncrypt, "<secret>", 8)
			}
			if fs.FakePath != "" {
				addPath(fs.FakePath)
			}
		}
		if st.Device.OriginalName != "" {
			addReplacement(repl, st.Device.OriginalName, "<device-name>", 4)
		}
		if st.Device.FakeName != "" {
			addReplacement(repl, st.Device.FakeName, "<device-name>", 4)
		}
	}

	cfg, err := loadSettingConfig(configPath)
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		if devices, ok := cfg.root["3"].([]any); ok {
			for _, dv := range devices {
				dm, ok := dv.(map[string]any)
				if !ok {
					continue
				}
				raw, _ := dm["1"].([]byte)
				name, _ := mapString(dm, "2")
				addDeviceIdentifier(repl, raw, name)
			}
		}
		if folders, ok := cfg.root["2"].([]any); ok {
			for _, fv := range folders {
				fm, ok := fv.(map[string]any)
				if !ok {
					continue
				}
				addFolderValues(repl, paths, fm)
				if p, ok := mapString(fm, "4"); ok {
					addPath(p)
				}
			}
		}
		if gui, ok := cfg.root["4"].(map[string]any); ok {
			if v, ok := mapString(gui, "4"); ok && len(v) >= 8 {
				addReplacement(repl, v, "<password>", 8)
			}
			if v, ok := mapString(gui, "6"); ok && len(v) >= 8 {
				addReplacement(repl, v, "<api-key>", 8)
			}
		}
		if ldap, ok := cfg.root["11"].(map[string]any); ok {
			for _, v := range ldap {
				if s, ok := v.(string); ok && len(s) >= 8 {
					addReplacement(repl, s, "<ldap-value>", 8)
				}
			}
		}
	}

	replList := make([]replacement, 0, len(repl))
	for old, newStr := range repl {
		replList = append(replList, replacement{old: old, new: newStr})
	}
	sort.Slice(replList, func(i, j int) bool { return len(replList[i].old) > len(replList[j].old) })

	pathList := make([]string, 0, len(paths))
	for p := range paths {
		pathList = append(pathList, p)
	}
	sort.Slice(pathList, func(i, j int) bool { return len(pathList[i]) > len(pathList[j]) })
	patterns := make([]*regexp.Regexp, 0, len(pathList))
	for _, p := range pathList {
		// A known path may contain spaces.  Once the path itself is matched,
		// swallow any following slash-delimited subpath through end of line.
		// Stack file lines are handled separately before this step.
		pat := regexp.MustCompile(regexp.QuoteMeta(p) + `(?:[\\/][^\n\r]*)?`)
		patterns = append(patterns, pat)
	}
	return &sanitizer{repls: replList, knownPatterns: patterns, archiveDir: filepath.Join(dataDir, "privacy-originals")}, nil
}

func redactPanicMessage(text string) string {
	lines := strings.Split(text, "\n")
	header := -1
	var label string
	for i, line := range lines {
		for _, candidate := range []string{"panic:", "fatal error:", "runtime error:"} {
			if strings.HasPrefix(line, candidate) {
				header = i
				label = strings.TrimSuffix(candidate, ":")
				break
			}
		}
		if header >= 0 {
			break
		}
	}
	if header < 0 {
		return text
	}
	j := header + 1
	for j < len(lines) && !strings.HasPrefix(lines[j], "goroutine ") {
		j++
	}
	out := label + ": <redacted-panic-message>"
	if j < len(lines) {
		return out + "\n\n" + strings.Join(lines[j:], "\n")
	}
	return out + "\n"
}

func redactStackFileLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		m := reFileLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		indent, middle, lineNo, suffix := m[1], m[2], m[3], m[4]
		if !(strings.HasSuffix(middle, ".go") || strings.HasSuffix(middle, ".s") ||
			strings.HasSuffix(middle, ".c") || strings.HasSuffix(middle, ".h")) {
			continue
		}
		lines[i] = indent + "<redacted-path>:" + lineNo + suffix
	}
	return strings.Join(lines, "\n")
}

func (s *sanitizer) sanitize(text string) string {
	text = redactPanicMessage(text)
	text = redactStackFileLines(text)
	for _, re := range s.knownPatterns {
		text = re.ReplaceAllString(text, "<redacted-path>")
	}
	for _, r := range s.repls {
		text = strings.ReplaceAll(text, r.old, r.new)
	}
	text = reDeviceID.ReplaceAllString(text, "<device-id>")
	text = reHex64.ReplaceAllString(text, "<hex-id>")
	text = reBase32.ReplaceAllString(text, "<secret>")
	text = reLongNum.ReplaceAllString(text, "<folder-id>")
	text = reUser.ReplaceAllString(text, "user=<user>")
	text = reHost.ReplaceAllString(text, "host=<hostname>")
	text = reAbsPath.ReplaceAllString(text, "${1}<redacted-path>")
	return text
}

// sanitizePendingPanics sanitizes every pending panic-*.log in dataDir and
// archives the original under dataDir/privacy-originals.  It is idempotent.
func sanitizePendingPanics(home, configPath, dataDir string) (int, error) {
	if dataDir == "" {
		dataDir = home
	}
	s, err := newSanitizer(home, configPath, dataDir)
	if err != nil {
		return 0, err
	}
	files, err := filepath.Glob(filepath.Join(dataDir, "panic-*.log"))
	if err != nil {
		return 0, err
	}
	count := 0
	for _, file := range files {
		base := filepath.Base(file)
		if strings.HasSuffix(base, ".reported.log") {
			continue
		}
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return count, fmt.Errorf("read %s: %w", base, err)
		}
		text := string(raw)
		clean := s.sanitize(text)
		if clean == text {
			continue
		}
		if err := os.MkdirAll(s.archiveDir, 0o700); err != nil {
			return count, err
		}
		arc := filepath.Join(s.archiveDir, base+".orig")
		if fileExists(arc) {
			arc = filepath.Join(s.archiveDir, fmt.Sprintf("%s.orig.%d", base, time.Now().UnixNano()))
		}
		if err := writeFileAtomic(arc, raw, 0o600); err != nil {
			return count, fmt.Errorf("archive %s: %w", base, err)
		}
		if err := writeFileAtomic(file, []byte(clean), 0o600); err != nil {
			return count, fmt.Errorf("write sanitized %s: %w", base, err)
		}
		count++
	}
	return count, nil
}
