package main

import (
	"strings"
	"testing"
)

func TestRedactPanicMessage(t *testing.T) {
	in := "panic: secret token PANIC_SECRET\n\ngoroutine 1 [running]:\nmain.foo()\n\t/srv/private/main.go:10 +0x1\n"
	out := redactPanicMessage(in)
	if !strings.HasPrefix(out, "panic: <redacted-panic-message>\n") {
		t.Fatalf("panic message was not redacted: %q", out)
	}
	if !strings.Contains(out, "goroutine 1 [running]:") {
		t.Fatalf("stack header was dropped: %q", out)
	}
	if strings.Contains(out, "PANIC_SECRET") {
		t.Fatalf("panic token survived: %q", out)
	}
}

func TestRedactPanicMessageNoHeader(t *testing.T) {
	in := "plain log line\nsecond line\n"
	if out := redactPanicMessage(in); out != in {
		t.Fatalf("text without a panic header was changed: %q", out)
	}
}

func TestRedactStackFileLines(t *testing.T) {
	in := "main.foo()\n\t/srv/private/main.go:10 +0x1\nmain.bar()\n\t/srv/private/data.txt:20\n"
	out := redactStackFileLines(in)
	if !strings.Contains(out, "\t<redacted-path>:10 +0x1") {
		t.Fatalf("Go stack path was not redacted: %q", out)
	}
	if !strings.Contains(out, "/srv/private/data.txt:20") {
		t.Fatalf("non-code file line was changed: %q", out)
	}
}
