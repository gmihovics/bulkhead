package main

import (
	"encoding/xml"
	"strings"
	"testing"
)

var testService = service{
	Exe:     "/Users/me/My Tools/bulkhead",
	Home:    "/Users/me/.bulkhead-50%",
	HomeSet: true,
	Path:    "/usr/bin:/bin:/opt/homebrew/bin",
	Log:     "/Users/me/.bulkhead-50%/daemon.log",
}

func TestLaunchdPlist(t *testing.T) {
	p := testService.launchdPlist("dev.bulkhead.abcd.daemon")
	// Well-formed XML, with the values escaped.
	d := xml.NewDecoder(strings.NewReader(p))
	d.Strict = false // the DOCTYPE
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("plist is not well-formed: %v\n%s", err, p)
			}
			break
		}
	}
	for _, want := range []string{
		"<string>/Users/me/My Tools/bulkhead</string>",
		"<key>BULKHEAD_SERVICE</key>\n\t\t<string>launchd</string>",
		"<key>BULKHEAD_HOME</key>\n\t\t<string>/Users/me/.bulkhead-50%</string>",
		"<key>SuccessfulExit</key>\n\t\t<false/>",
		"<key>AbandonProcessGroup</key>\n\t<true/>",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q:\n%s", want, p)
		}
	}
	noHome := testService
	noHome.HomeSet = false
	if strings.Contains(noHome.launchdPlist("x"), "BULKHEAD_HOME") {
		t.Error("the default home needs no BULKHEAD_HOME")
	}
}

func TestSystemdUnit(t *testing.T) {
	u := testService.systemdUnit()
	for _, want := range []string{
		`ExecStart="/Users/me/My Tools/bulkhead" daemon run`,
		`Environment="BULKHEAD_SERVICE=systemd"`,
		`Environment="BULKHEAD_HOME=/Users/me/.bulkhead-50%%"`, // % escaped
		"Restart=on-failure",
		"KillMode=process",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
}

// Nothing but locations goes into a service definition: never the
// caller's environment, which may hold credential values.
func TestServiceEnvHoldsNoSecrets(t *testing.T) {
	t.Setenv("SOME_API_KEY", "sk-must-not-appear")
	for _, def := range []string{testService.launchdPlist("x"), testService.systemdUnit()} {
		if strings.Contains(def, "sk-must-not-appear") {
			t.Fatalf("service definition leaked the environment:\n%s", def)
		}
	}
	var keys []string
	for _, kv := range testService.env("launchd") {
		keys = append(keys, kv[0])
	}
	if got := strings.Join(keys, ","); got != "BULKHEAD_SERVICE,PATH,BULKHEAD_HOME" {
		t.Errorf("service env = %s", got)
	}
}

func TestServiceName(t *testing.T) {
	t.Setenv("BULKHEAD_HOME", "")
	def, err := defaultHome()
	if err != nil {
		t.Fatal(err)
	}
	if n := serviceName(def); n != "bulkhead" {
		t.Errorf("default home: %s", n)
	}
	a, b := serviceName("/tmp/a"), serviceName("/tmp/b")
	if a == b || !strings.HasPrefix(a, "bulkhead-") {
		t.Errorf("other homes: %s %s", a, b)
	}
}
