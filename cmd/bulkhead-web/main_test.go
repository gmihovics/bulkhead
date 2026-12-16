package main

import "testing"

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:7400": "127.0.0.1:7400",
		"localhost:0":    "127.0.0.1:0",
		"[::1]:7400":     "[::1]:7400",
		"0.0.0.0:7400":   "",
		":7400":          "",
		"10.0.0.5:7400":  "",
		"example.com:80": "",
		"127.0.0.1":      "",
	} {
		got, err := loopbackAddr(addr)
		if want == "" {
			if err == nil {
				t.Errorf("loopbackAddr(%q) = %q, want an error", addr, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("loopbackAddr(%q) = %q, %v; want %q", addr, got, err, want)
		}
	}
}
