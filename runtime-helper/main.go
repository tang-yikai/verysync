package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	helperVersion        = "1.1.0"
	defaultRuntimeBinary = "/usr/bin/verysync"
	defaultRuntimeHome   = "/data/.config"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var code int
	switch cmd {
	case "run":
		code = cmdRun(args)
	case "prepare-config":
		code = cmdPrepareConfig(args)
	case "restore-config":
		code = cmdRestoreConfig(args)
	case "sanitize-panics":
		code = cmdSanitizePanics(args)
	case "usage-proxy":
		code = cmdUsageProxy(args)
	case "version", "--version", "-version":
		fmt.Println("vsprivacy-runtime " + helperVersion)
		code = 0
	case "help", "--help", "-h":
		printUsage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "vsprivacy-runtime: unknown command %q\n\n", cmd)
		printUsage()
		code = 2
	}
	os.Exit(code)
}

func printUsage() {
	fmt.Fprint(os.Stderr, `vsprivacy-runtime `+helperVersion+`

Apply verysync privacy decoys at runtime and supervise the server process.

Usage:
  vsprivacy-runtime run [options] [-- verysync-args...]
  vsprivacy-runtime prepare-config [options]
  vsprivacy-runtime restore-config [options]
  vsprivacy-runtime sanitize-panics [options]
  vsprivacy-runtime usage-proxy [options]
  vsprivacy-runtime version

run applies per-folder config decoys, sanitizes pending panic logs, starts the
local usage-report proxy, then starts verysync and forwards signals to it.  If
verysync arguments are omitted it defaults to "serve".  Pass verysync flags
after "--".

Common run options:
  --binary PATH          verysync binary (default /usr/bin/verysync)
  --home PATH            config/data home (default /data/.config)
  --config PATH          setting.dat path (default <home>/setting.dat)
  --data-dir PATH        directory with panic-*.log (default <home>)
  --fake-path-prefix P   fake prefix used for folder labels (default /home/alice/Sync)
  --fake-device-name N   fake device name (default workstation)
  --usage-listen ADDR    local proxy listen address (default 127.0.0.1:1808)
  --usage-forward-url U  where fake reports are forwarded
  --usage-dry-run        print fake reports and do not forward them
  --no-usage-proxy       do not start the proxy (usage reports fail locally)
  --usage-timeout SEC    upstream timeout for forwarded reports (default 30)
  --no-inject-home       do not add --home to verysync arguments
  --verbose              more diagnostics
`)
}

func parseFlagSet(fs *flag.FlagSet, args []string) (bool, int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, 0
		}
		return false, 2
	}
	return true, 0
}

func resolveConfigPath(home, config string) string {
	if config != "" {
		return config
	}
	return filepath.Join(home, "setting.dat")
}

func resolveDataDir(home, dataDir string) string {
	if dataDir != "" {
		return dataDir
	}
	return home
}

func findChildHome(args []string) (string, bool) {
	var value string
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-home" || a == "--home":
			found = true
			if i+1 < len(args) {
				value = args[i+1]
				i++
			} else {
				value = ""
			}
		case strings.HasPrefix(a, "-home="):
			found = true
			value = strings.TrimPrefix(a, "-home=")
		case strings.HasPrefix(a, "--home="):
			found = true
			value = strings.TrimPrefix(a, "--home=")
		}
	}
	return value, found
}

func samePath(a, b string) bool {
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		return filepath.Clean(aa) == filepath.Clean(bb)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func cmdPrepareConfig(args []string) int {
	fs := flag.NewFlagSet("prepare-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	home := fs.String("home", defaultRuntimeHome, "verysync config home")
	config := fs.String("config", "", "setting.dat path (default <home>/setting.dat)")
	fakePrefix := fs.String("fake-path-prefix", envDefault(envFakePathPrefix, ""), "fake home prefix; default: random per-host /home/<callsign>/Sync")
	fakeDevice := fs.String("fake-device-name", envDefault(envFakeDeviceName, ""), "fake device name; default: random per-host callsign")
	if ok, code := parseFlagSet(fs, args); !ok {
		return code
	}

	cfgPath := resolveConfigPath(*home, *config)
	st, res, err := prepareRuntimeConfig(*home, cfgPath, *fakePrefix, *fakeDevice)
	if err != nil {
		log.Printf("prepare-config: %v", err)
		return 1
	}
	if !res.ConfigFound {
		fmt.Printf("no setting.dat at %s; nothing to prepare\n", cfgPath)
		return 0
	}
	fmt.Printf("prepared %s: folders=%d config_changed=%t state_changed=%t fake_device=%s fake_home=%s\n",
		cfgPath, res.FolderCount, res.ConfigChanged, res.StateChanged, st.Device.FakeName, st.FakePathPrefix)
	return 0
}

func cmdRestoreConfig(args []string) int {
	fs := flag.NewFlagSet("restore-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	home := fs.String("home", defaultRuntimeHome, "verysync config home")
	config := fs.String("config", "", "setting.dat path (default <home>/setting.dat)")
	if ok, code := parseFlagSet(fs, args); !ok {
		return code
	}

	cfgPath := resolveConfigPath(*home, *config)
	if !fileExists(cfgPath) {
		fmt.Printf("no setting.dat at %s; nothing to restore\n", cfgPath)
		return 0
	}
	changed, err := restoreRuntimeConfig(*home, cfgPath)
	if err != nil {
		log.Printf("restore-config: %v", err)
		return 1
	}
	if changed {
		fmt.Println("restored original runtime config values")
	} else {
		fmt.Println("no runtime decoys found to restore")
	}
	return 0
}

func cmdSanitizePanics(args []string) int {
	fs := flag.NewFlagSet("sanitize-panics", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	home := fs.String("home", defaultRuntimeHome, "verysync config home")
	config := fs.String("config", "", "setting.dat path (default <home>/setting.dat)")
	dataDir := fs.String("data-dir", "", "directory with panic-*.log (default <home>)")
	if ok, code := parseFlagSet(fs, args); !ok {
		return code
	}

	cfgPath := resolveConfigPath(*home, *config)
	count, err := sanitizePendingPanics(*home, cfgPath, resolveDataDir(*home, *dataDir))
	if err != nil {
		log.Printf("sanitize-panics: %v", err)
		return 1
	}
	fmt.Printf("sanitized %d pending panic log(s)\n", count)
	return 0
}

func cmdUsageProxy(args []string) int {
	fs := flag.NewFlagSet("usage-proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", defaultUsageListen, "listen address")
	forward := fs.String("forward-url", envDefault(envUsageForwardURL, defaultForwardURL), "forward URL for fake reports")
	dryRun := fs.Bool("dry-run", false, "print fake reports instead of forwarding")
	once := fs.Bool("once", false, "serve one request and exit")
	timeoutSec := fs.Int("timeout", 30, "upstream timeout in seconds")
	verbose := fs.Bool("verbose", false, "more diagnostics")
	if ok, code := parseFlagSet(fs, args); !ok {
		return code
	}

	logger := log.New(os.Stderr, "vsprivacy-runtime: ", log.LstdFlags)
	p := newUsageProxy(usageProxyOptions{
		listen:     *listen,
		forwardURL: *forward,
		dryRun:     *dryRun,
		once:       *once,
		verbose:    *verbose,
		timeout:    time.Duration(*timeoutSec) * time.Second,
	}, logger, os.Stdout)
	if err := p.start(); err != nil {
		logger.Printf("start usage proxy: %v", err)
		return 1
	}
	logger.Printf("usage proxy listening on %s (forward=%s)", *listen, *forward)
	if *dryRun {
		logger.Printf("dry-run: fake reports are printed, nothing is forwarded")
	}
	<-p.done
	return 0
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	binary := fs.String("binary", defaultRuntimeBinary, "verysync binary to supervise")
	home := fs.String("home", defaultRuntimeHome, "config/data home")
	config := fs.String("config", "", "setting.dat path (default <home>/setting.dat)")
	dataDir := fs.String("data-dir", "", "directory with panic-*.log (default <home>)")
	fakePrefix := fs.String("fake-path-prefix", envDefault(envFakePathPrefix, ""), "fake home prefix; default: random per-host /home/<callsign>/Sync")
	fakeDevice := fs.String("fake-device-name", envDefault(envFakeDeviceName, ""), "fake device name; default: random per-host callsign")
	usageListen := fs.String("usage-listen", defaultUsageListen, "local usage proxy listen address")
	usageForward := fs.String("usage-forward-url", envDefault(envUsageForwardURL, defaultForwardURL), "where fake usage reports are forwarded")
	usageDryRun := fs.Bool("usage-dry-run", false, "print fake usage reports and do not forward them")
	noUsageProxy := fs.Bool("no-usage-proxy", false, "do not start the usage proxy")
	usageTimeout := fs.Int("usage-timeout", 30, "upstream usage report timeout in seconds")
	noInjectHome := fs.Bool("no-inject-home", false, "do not add --home to verysync arguments")
	verbose := fs.Bool("verbose", false, "more diagnostics")
	if ok, code := parseFlagSet(fs, args); !ok {
		return code
	}
	childArgs := fs.Args()
	if len(childArgs) == 0 {
		childArgs = []string{"serve"}
	}

	logger := log.New(os.Stderr, "vsprivacy-runtime: ", log.LstdFlags)

	// The helper's config decoys and sanitizer use --home, so the supervised
	// process must use the same home.  Inject it when the caller did not pass
	// one; refuse to run with a conflicting explicit value.
	if childHome, ok := findChildHome(childArgs); ok {
		if !samePath(childHome, *home) {
			logger.Printf("child --home %q does not match helper --home %q; refusing to start", childHome, *home)
			return 1
		}
	} else if !*noInjectHome {
		childArgs = append(childArgs, "--home", *home)
	}

	if info, err := os.Stat(*binary); err != nil {
		logger.Printf("binary not accessible: %s: %v; refusing to start", *binary, err)
		return 1
	} else if info.IsDir() {
		logger.Printf("binary path is a directory: %s; refusing to start", *binary)
		return 1
	}

	// Install signal handling before the first mutating step.  Signals that
	// arrive while preparing config or panic logs stay queued and are checked
	// before the child is started or forwarded once it is running.
	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigCh)

	cfgPath := resolveConfigPath(*home, *config)
	dataPath := resolveDataDir(*home, *dataDir)

	if err := os.MkdirAll(*home, 0o700); err != nil {
		logger.Printf("cannot create home directory %s: %v; refusing to start", *home, err)
		return 1
	}

	if st, res, err := prepareRuntimeConfig(*home, cfgPath, *fakePrefix, *fakeDevice); err != nil {
		logger.Printf("config decoy preparation failed: %v; refusing to start", err)
		return 1
	} else if res.ConfigFound {
		logger.Printf("config decoys ready (folders=%d, config_changed=%t, state_changed=%t, fake_device=%s, fake_home=%s)",
			res.FolderCount, res.ConfigChanged, res.StateChanged, st.Device.FakeName, st.FakePathPrefix)
	} else {
		logger.Printf("no setting.dat yet; folder decoys will be applied on the next start")
	}

	if n, err := sanitizePendingPanics(*home, cfgPath, dataPath); err != nil {
		logger.Printf("panic sanitizer failed: %v; refusing to start", err)
		return 1
	} else if n > 0 {
		logger.Printf("sanitized %d pending panic log(s)", n)
	} else if *verbose {
		logger.Printf("no pending panic logs needed sanitization")
	}

	if *noUsageProxy {
		logger.Printf("usage proxy disabled by request; usage reports will fail locally")
	} else {
		p := newUsageProxy(usageProxyOptions{
			listen:     *usageListen,
			forwardURL: *usageForward,
			dryRun:     *usageDryRun,
			verbose:    *verbose,
			timeout:    time.Duration(*usageTimeout) * time.Second,
		}, logger, os.Stdout)
		if err := p.start(); err != nil {
			logger.Printf("usage proxy failed to start on %s: %v; refusing to start", *usageListen, err)
			_ = p.close()
			return 1
		}
		defer func() { _ = p.close() }()
		logger.Printf("usage proxy listening on %s (forward=%s)", *usageListen, *usageForward)
		if *usageDryRun {
			logger.Printf("usage proxy dry-run: fake reports are printed, not forwarded")
		}
	}

	select {
	case sig := <-sigCh:
		logger.Printf("received %s before verysync start; exiting", sig)
		return signalExitCode(sig)
	default:
	}

	child := exec.Command(*binary, childArgs...)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = os.Environ()
	if err := child.Start(); err != nil {
		logger.Printf("failed to start %s: %v", *binary, err)
		return 1
	}
	logger.Printf("supervising child process (pid=%d)", child.Process.Pid)

	forwardDone := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if err := child.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
					logger.Printf("forward signal %s: %v", sig, err)
				} else if *verbose {
					logger.Printf("forwarded %s to verysync", sig)
				}
			case <-forwardDone:
				return
			}
		}
	}()

	waitErr := child.Wait()
	close(forwardDone)
	if waitErr != nil {
		if *verbose {
			logger.Printf("verysync exited: %v", waitErr)
		}
	}
	return exitCodeFromWait(waitErr)
}

func signalExitCode(sig os.Signal) int {
	if s, ok := sig.(syscall.Signal); ok {
		return 128 + int(s)
	}
	return 1
}

func exitCodeFromWait(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				return 128 + int(status.Signal())
			}
			if code := status.ExitStatus(); code >= 0 {
				return code
			}
		}
		if code := exitErr.ExitCode(); code >= 0 {
			return code
		}
	}
	return 1
}
