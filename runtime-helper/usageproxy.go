package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxUsageReportBytes = 4 << 20
	usageIDAlphabet     = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

var errUsageReportTooLarge = errors.New("usage report too large")

type usageProxyOptions struct {
	listen     string
	forwardURL string
	dryRun     bool
	once       bool
	verbose    bool
	timeout    time.Duration
}

type usageProxy struct {
	opts     usageProxyOptions
	logger   *log.Logger
	out      io.Writer
	client   *http.Client
	server   *http.Server
	listener net.Listener
	done     chan struct{}
	closeOne sync.Once
	closeErr error
}

func newUsageProxy(opts usageProxyOptions, logger *log.Logger, out io.Writer) *usageProxy {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if out == nil {
		out = io.Discard
	}
	if opts.timeout <= 0 {
		opts.timeout = 30 * time.Second
	}
	return &usageProxy{
		opts:   opts,
		logger: logger,
		out:    out,
		client: &http.Client{Timeout: opts.timeout},
		done:   make(chan struct{}),
	}
}

func (p *usageProxy) start() error {
	ln, err := net.Listen("tcp", p.opts.listen)
	if err != nil {
		return err
	}
	p.listener = ln
	p.server = &http.Server{Handler: p}
	go func() {
		defer close(p.done)
		err := p.server.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.logger.Printf("usage proxy server error: %v", err)
		}
	}()
	return nil
}

func (p *usageProxy) close() error {
	p.closeOne.Do(func() {
		if p.server == nil {
			if p.listener != nil {
				p.closeErr = p.listener.Close()
			}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		p.closeErr = p.server.Shutdown(ctx)
		if p.closeErr != nil {
			_ = p.server.Close()
		}
		if p.listener != nil {
			_ = p.listener.Close()
		}
	})
	return p.closeErr
}

func (p *usageProxy) maybeStop() {
	if !p.opts.once || p.server == nil {
		return
	}
	go func() { _ = p.close() }()
}

func (p *usageProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeUsageResponse(w, http.StatusOK, []byte(`{"ok":true}`), "application/json")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeUsageResponse(w, http.StatusMethodNotAllowed, []byte(`{"error":"method not allowed"}`), "application/json")
		return
	}

	raw, err := readUsageRequestBody(r)
	if err != nil {
		msg := "bad report"
		if strings.Contains(err.Error(), "gzip") {
			msg = "bad gzip"
		}
		if errors.Is(err, errUsageReportTooLarge) {
			msg = "report too large"
		}
		writeUsageResponse(w, http.StatusBadRequest, []byte(`{"error":"`+msg+`"}`), "application/json")
		return
	}

	var real map[string]any
	if err := json.Unmarshal(raw, &real); err != nil || real == nil {
		writeUsageResponse(w, http.StatusBadRequest, []byte(`{"error":"bad report"}`), "application/json")
		return
	}
	if p.opts.verbose {
		p.logger.Printf("received usage report (%d bytes)", len(raw))
	}

	fake, err := buildFakeUsageReport(real)
	if err != nil {
		p.logger.Printf("could not build fake usage report: %v", err)
		writeUsageResponse(w, http.StatusInternalServerError, []byte(`{"error":"fake report generation failed"}`), "application/json")
		return
	}
	fakeBody, err := json.Marshal(fake)
	if err != nil {
		p.logger.Printf("could not encode fake usage report: %v", err)
		writeUsageResponse(w, http.StatusInternalServerError, []byte(`{"error":"fake report encoding failed"}`), "application/json")
		return
	}

	if p.opts.dryRun {
		fmt.Fprintf(p.out, "FAKE_USAGE_REPORT %s\n", fakeBody)
		writeUsageResponse(w, http.StatusOK, []byte(`{"ok":true}`), "application/json")
		p.maybeStop()
		return
	}

	status, body, ctype, err := p.forward(r, fakeBody)
	if err != nil {
		p.logger.Printf("usage report forward failed: %v", err)
		if strings.Contains(err.Error(), "certificate is valid for") {
			p.logger.Printf(
				"TLS hostname mismatch; the real report was NOT forwarded. The vendor's certificate does not match the configured forward URL. Override --usage-forward-url or %s if you trust the certificate's hostname.",
				envUsageForwardURL,
			)
		}
		errBody, _ := json.Marshal(map[string]string{"error": err.Error()})
		writeUsageResponse(w, http.StatusBadGateway, errBody, "application/json")
		p.maybeStop()
		return
	}
	if p.opts.verbose {
		p.logger.Printf("forwarded randomized usage report (upstream status=%d)", status)
	}
	writeUsageResponse(w, status, body, ctype)
	p.maybeStop()
}

func readUsageRequestBody(r *http.Request) ([]byte, error) {
	raw, err := readLimited(r.Body, maxUsageReportBytes)
	if err != nil {
		return nil, err
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, errors.New("bad gzip")
		}
		defer zr.Close()
		out, err := readLimited(zr, maxUsageReportBytes)
		if err != nil {
			return nil, errors.New("bad gzip")
		}
		return out, nil
	}
	return raw, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errUsageReportTooLarge
	}
	return b, nil
}

func writeUsageResponse(w http.ResponseWriter, status int, body []byte, ctype string) {
	if ctype == "" {
		ctype = "application/json"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (p *usageProxy) forward(in *http.Request, body []byte) (int, []byte, string, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, p.opts.forwardURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	ua := in.Header.Get("User-Agent")
	if ua == "" {
		ua = "Verysync"
	}
	req.Header.Set("User-Agent", ua)

	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	respBody, err := readLimited(resp.Body, maxUsageReportBytes)
	if err != nil {
		return 0, nil, "", err
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(respBody))
		if err == nil {
			if out, err := readLimited(zr, maxUsageReportBytes); err == nil {
				respBody = out
			}
			_ = zr.Close()
		}
	}
	ctype := resp.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/json"
	}
	return resp.StatusCode, respBody, ctype, nil
}

type usageRandom struct {
	err error
}

func (r *usageRandom) intn(n int64) int64 {
	if r.err != nil || n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		r.err = err
		return 0
	}
	return v.Int64()
}

func (r *usageRandom) choiceInts(values ...int64) int64 {
	return values[r.intn(int64(len(values)))]
}

func (r *usageRandom) choiceStrings(values ...string) string {
	return values[r.intn(int64(len(values)))]
}

func (r *usageRandom) id(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = usageIDAlphabet[r.intn(int64(len(usageIDAlphabet)))]
	}
	return string(b)
}

func buildFakeUsageReport(real map[string]any) (map[string]any, error) {
	r := &usageRandom{}

	cpu := r.choiceInts(2, 4, 6, 8, 12, 16)
	memMB := 4096 + r.intn(61441)
	perf := math.Round((70+float64(r.intn(181))+float64(r.intn(100))/100.0)*100) / 100
	memoryUsage := 8 + r.intn(240)
	processRSS := 30 + r.intn(171)
	uptime := 60 + r.intn(604741)
	nat := r.choiceStrings("unknown", "fullcone", "restricted", "symmetric")
	numFolders := r.choiceInts(0, 1, 1, 1, 2, 3)
	numDevices := numFolders + 1
	totFiles := int64(0)
	if numFolders > 0 {
		totFiles = r.intn(6001)
	}

	folderUses := map[string]any{}
	folderUsesV3 := map[string]any{}
	if numFolders > 0 {
		folderUses = map[string]any{
			"sendreceive":   numFolders,
			"autoNormalize": numFolders,
		}
		folderUsesV3 = map[string]any{
			"scanProgressDisabled": numFolders,
			"conflictsOther":       numFolders,
			"fsWatcherEnabled":     numFolders,
			"pullOrder":            map[string]any{"random": numFolders},
			"filesystemType":       map[string]any{"basic": numFolders},
			"fsWatcherDelays":      []int{10},
			"modTimeWindowS":       []int{0},
			"maxConcurrentWrites":  []int{16},
			"blockPullOrder":       map[string]any{"standard": numFolders},
			"copyRangeMethod":      map[string]any{"standard": numFolders},
			"noBlockIndexing":      numFolders,
		}
	}

	upgradeManual := r.intn(3) != 2
	upgradeAuto := r.intn(3) != 2
	uniqueID := r.id(8)

	if r.err != nil {
		return nil, r.err
	}

	urVersion := any(3)
	if v, ok := real["urVersion"].(float64); ok {
		urVersion = v
	}
	version := ""
	if v, ok := real["version"].(string); ok {
		version = v
	}
	longVersion := ""
	if v, ok := real["longVersion"].(string); ok {
		longVersion = v
	}
	platform := "linux-amd64"
	if v, ok := real["platform"].(string); ok && v != "" {
		platform = v
	}

	return map[string]any{
		"uniqueID":       uniqueID,
		"version":        version,
		"longVersion":    longVersion,
		"platform":       platform,
		"urVersion":      urVersion,
		"received":       time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"numCPU":         cpu,
		"memorySize":     memMB,
		"memoryUsageMiB": memoryUsage,
		"processRSSMiB":  processRSS,
		"sha256Perf":     perf,
		"hashPerf":       perf,
		"natType":        nat,
		"uptime":         uptime,
		"numFolders":     numFolders,
		"numDevices":     numDevices,
		"totFiles":       totFiles,
		"folderMaxFiles": totFiles,
		"folderUses":     folderUses,
		"folderUsesV3":   folderUsesV3,
		"deviceUses": map[string]any{
			"compressMetadata": 1,
			"dynamicAddr":      1,
		},
		"deviceUsesV3": map[string]any{},
		"rescanIntvs":  []int64{r.choiceInts(3600, 7200, 14400, 86400)},
		"ignoreStats": map[string]any{
			"lines":     73,
			"inverts":   4,
			"folded":    4,
			"deletable": 65,
			"rooted":    5,
			"stars":     27,
		},
		"blockStats": map[string]any{},
		"database":   map[string]any{},
		"guiStats": map[string]any{
			"enabled":               1,
			"insecureSkipHostCheck": 1,
			"listenLocal":           1,
			"theme":                 map[string]any{"default": 1},
		},
		"announce": map[string]any{
			"globalEnabled":     true,
			"localEnabled":      true,
			"defaultServersDNS": 1,
		},
		"relays": map[string]any{
			"enabled":        true,
			"defaultServers": 1,
		},
		"upgradeAllowedManual":       upgradeManual,
		"upgradeAllowedAuto":         upgradeAuto,
		"overwriteRemoteDeviceNames": true,
		"progressEmitterEnabled":     true,
		"customDefaultFolderPath":    true,
		"customTempIndexMinBlocks":   true,
	}, nil
}
