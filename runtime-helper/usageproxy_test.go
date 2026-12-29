package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildFakeUsageReport(t *testing.T) {
	real := map[string]any{
		"uniqueID":       "REALID12",
		"version":        "v2.33.2",
		"longVersion":    "verysync v2.33.2 test build",
		"platform":       "linux-amd64",
		"urVersion":      float64(3),
		"numCPU":         float64(64),
		"numFolders":     float64(99),
		"uptime":         float64(1234567),
		"secretDeviceID": "SECRET-DEVICE",
		"path":           "/home/real/secret",
		"localApiKey":    "SECRET-KEY",
	}

	fake, err := buildFakeUsageReport(real)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := fake["uniqueID"].(string)
	if id == "REALID12" || len(id) != 8 {
		t.Fatalf("unexpected fake uniqueID %q", id)
	}
	if fake["version"] != "v2.33.2" || fake["longVersion"] != "verysync v2.33.2 test build" {
		t.Fatalf("version fields were not retained: %#v", fake)
	}
	if fake["platform"] != "linux-amd64" || fake["urVersion"] != float64(3) {
		t.Fatalf("platform/urVersion were not retained: %#v", fake)
	}
	for _, key := range []string{"secretDeviceID", "path", "localApiKey"} {
		if _, ok := fake[key]; ok {
			t.Fatalf("identifying field %q leaked into fake report", key)
		}
	}
	if fake["numCPU"] == float64(64) || fake["numFolders"] == float64(99) || fake["uptime"] == float64(1234567) {
		t.Fatalf("real metrics were not randomized: %#v", fake)
	}
	numFolders, _ := fake["numFolders"].(int64)
	numDevices, _ := fake["numDevices"].(int64)
	if numDevices != numFolders+1 {
		t.Fatalf("numDevices=%d, want numFolders+1=%d", numDevices, numFolders+1)
	}
	body, err := json.Marshal(fake)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"REALID12", "SECRET-DEVICE", "/home/real/secret", "SECRET-KEY"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("fake JSON contains real value %q: %s", secret, body)
		}
	}
}

func TestUsageProxyDryRun(t *testing.T) {
	var out bytes.Buffer
	p := newUsageProxy(usageProxyOptions{dryRun: true}, log.New(io.Discard, "", 0), &out)
	body := `{"uniqueID":"REALID12","version":"v2.33.2","longVersion":"test","platform":"linux-amd64","urVersion":3,"path":"/home/real/secret"}`
	req := httptest.NewRequest(http.MethodPost, "/newdata?x=", strings.NewReader(body))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Fatalf("unexpected response body %q", rec.Body.String())
	}
	line := strings.TrimSpace(out.String())
	if !strings.HasPrefix(line, "FAKE_USAGE_REPORT ") {
		t.Fatalf("dry-run output missing marker: %q", line)
	}
	if strings.Contains(line, "REALID12") || strings.Contains(line, "/home/real/secret") {
		t.Fatalf("dry-run output contains real report data: %s", line)
	}
	var fake map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "FAKE_USAGE_REPORT ")), &fake); err != nil {
		t.Fatalf("dry-run output is not valid JSON: %v", err)
	}
	if fake["version"] != "v2.33.2" {
		t.Fatalf("version not retained: %#v", fake)
	}
}

func TestUsageProxyGzipForward(t *testing.T) {
	type captured struct {
		body   []byte
		ua     string
		ctype  string
		method string
		path   string
	}
	got := make(chan captured, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- captured{
			body:   b,
			ua:     r.Header.Get("User-Agent"),
			ctype:  r.Header.Get("Content-Type"),
			method: r.Method,
			path:   r.URL.Path,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	p := newUsageProxy(usageProxyOptions{forwardURL: upstream.URL, timeout: 5 * time.Second}, log.New(io.Discard, "", 0), io.Discard)
	real := `{"uniqueID":"REALID12","version":"v2.33.2","longVersion":"test","platform":"linux-amd64","urVersion":3,"path":"/home/real/secret"}`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(real)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/newdata?x=", bytes.NewReader(gz.Bytes()))
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "VerysyncTest/1.0")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	cap := <-got
	if cap.method != http.MethodPost || cap.path != "/" {
		t.Fatalf("unexpected upstream request %s %s", cap.method, cap.path)
	}
	if cap.ua != "VerysyncTest/1.0" {
		t.Fatalf("user-agent not forwarded: %q", cap.ua)
	}
	if cap.ctype != "application/json" {
		t.Fatalf("content-type not set: %q", cap.ctype)
	}
	if bytes.Contains(cap.body, []byte("REALID12")) || bytes.Contains(cap.body, []byte("/home/real/secret")) {
		t.Fatalf("real report data was forwarded: %s", cap.body)
	}
	var fake map[string]any
	if err := json.Unmarshal(cap.body, &fake); err != nil {
		t.Fatalf("forwarded body is not valid JSON: %v", err)
	}
	if fake["version"] != "v2.33.2" {
		t.Fatalf("version not retained: %#v", fake)
	}
}

func TestUsageProxyRejectsBadReport(t *testing.T) {
	p := newUsageProxy(usageProxyOptions{}, log.New(io.Discard, "", 0), io.Discard)
	req := httptest.NewRequest(http.MethodPost, "/newdata?x=", strings.NewReader(`not json`))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUsageProxyGetHealth(t *testing.T) {
	p := newUsageProxy(usageProxyOptions{}, log.New(io.Discard, "", 0), io.Discard)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}
