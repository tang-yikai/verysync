package main

import "testing"

func TestFormatDeviceID(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	const want = "AAAQEAY-EAUDAOB-CAJBIFQ-YDIOB4B-IBCEQTC-QKRMFYX-YDENBWH-A5DYPQG"
	if got := formatDeviceID(raw); got != want {
		t.Fatalf("formatDeviceID()=%q, want %q", got, want)
	}
	if got := formatDeviceID([]byte{1, 2, 3}); got != "" {
		t.Fatalf("short input produced %q", got)
	}
}
