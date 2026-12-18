package main

import "testing"

func TestShareLink(t *testing.T) {
	base, token, err := shareLink(" https://mac.tailnet.ts.net/s/#share=abc_DEF-123 ")
	if err != nil || base.String() != "https://mac.tailnet.ts.net" || token != "abc_DEF-123" {
		t.Errorf("shareLink = %v %q %v", base, token, err)
	}
	for _, bad := range []string{"", "mac.tailnet.ts.net/s/#share=x", "ftp://h/s/#share=x", "https://h/s/", "https://h/s/#token=x"} {
		if _, _, err := shareLink(bad); err == nil {
			t.Errorf("shareLink(%q) must fail", bad)
		}
	}
}
