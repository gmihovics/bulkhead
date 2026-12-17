//go:build linux

package main

import (
	"strings"
	"testing"
)

const (
	systemCA = "-----BEGIN CERTIFICATE-----\nSYSTEM\n-----END CERTIFICATE-----\n"
	legacyCA = "-----BEGIN CERTIFICATE-----\nLEGACY\n-----END CERTIFICATE-----\n"
	oldProxy = "-----BEGIN CERTIFICATE-----\nOLDPROXY\n-----END CERTIFICATE-----\n"
	newProxy = "-----BEGIN CERTIFICATE-----\nNEWPROXY\n-----END CERTIFICATE-----\n"
)

func TestRewriteBundleConverges(t *testing.T) {
	// An older agent appended the legacy CA without a block.
	bundle := systemCA + "\n" + legacyCA
	b1 := rewriteBundle(bundle, []string{oldProxy}, []string{legacyCA})
	if strings.Contains(b1, "LEGACY") || !strings.Contains(b1, "SYSTEM") || !strings.Contains(b1, "OLDPROXY") {
		t.Fatalf("first rewrite:\n%s", b1)
	}
	// A reissued proxy CA replaces the block instead of adding to it.
	b2 := rewriteBundle(b1, []string{newProxy}, nil)
	if strings.Contains(b2, "OLDPROXY") || strings.Count(b2, "NEWPROXY") != 1 || strings.Count(b2, bundleBegin) != 1 {
		t.Fatalf("second rewrite:\n%s", b2)
	}
	// Idempotent.
	if b3 := rewriteBundle(b2, []string{newProxy}, nil); b3 != b2 {
		t.Errorf("not idempotent:\n%s\nvs\n%s", b2, b3)
	}
	// Nothing to trust: the block goes, the system CAs stay.
	if b4 := rewriteBundle(b2, nil, nil); strings.Contains(b4, "bulkhead") || !strings.Contains(b4, "SYSTEM") {
		t.Errorf("empty rewrite:\n%s", b4)
	}
}
