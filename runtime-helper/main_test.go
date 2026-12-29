package main

import "testing"

func TestFindChildHome(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		want  string
		found bool
	}{
		{name: "none", args: []string{"serve", "--no-browser"}, found: false},
		{name: "separate", args: []string{"--home", "/data/.config"}, want: "/data/.config", found: true},
		{name: "single dash equals", args: []string{"-home=/data/.config"}, want: "/data/.config", found: true},
		{name: "double dash equals", args: []string{"serve", "--home=/x"}, want: "/x", found: true},
		{name: "missing value", args: []string{"serve", "-home"}, want: "", found: true},
		{name: "last value wins", args: []string{"-home", "/a", "--home", "/b"}, want: "/b", found: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, found := findChildHome(tc.args)
			if found != tc.found || got != tc.want {
				t.Fatalf("findChildHome(%v) = %q, %v; want %q, %v", tc.args, got, found, tc.want, tc.found)
			}
		})
	}
}
