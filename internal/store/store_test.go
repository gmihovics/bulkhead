package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadConfigJSON(t *testing.T, content string) (Config, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return (&Store{Root: dir}).LoadConfig()
}

func TestLoadConfigCredentials(t *testing.T) {
	cfg, err := loadConfigJSON(t, `{"credentials":[
		{"name":"anthropic","host":"API.Anthropic.com","header":"x-api-key","valueEnv":"K"},
		{"name":"github","host":"api.github.com","header":"Authorization","valueEnv":"G","format":"Bearer %s"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := cfg.Credential("anthropic")
	if !ok || r.Host != "api.anthropic.com" {
		t.Errorf("anthropic = %+v, %v (host must be normalized)", r, ok)
	}
	if _, ok := cfg.Credential("missing"); ok {
		t.Error("lookup of an undefined credential succeeded")
	}
}

func TestLoadConfigRejectsBadCredentials(t *testing.T) {
	cases := map[string]struct{ rule, want string }{
		"unnamed":     {`{"host":"a.com","header":"h","valueEnv":"V"}`, `needs a "name"`},
		"bad name":    {`{"name":"Bad Name","host":"a.com","header":"h","valueEnv":"V"}`, "invalid name"},
		"wildcard":    {`{"name":"x","host":"*.a.com","header":"h","valueEnv":"V"}`, "must be exact"},
		"url host":    {`{"name":"x","host":"https://a.com","header":"h","valueEnv":"V"}`, "invalid host"},
		"bad header":  {`{"name":"x","host":"a.com","header":"x: y","valueEnv":"V"}`, "invalid header"},
		"no source":   {`{"name":"x","host":"a.com","header":"h"}`, "needs a secret"},
		"two sources": {`{"name":"x","host":"a.com","header":"h","valueEnv":"V","secret":"s"}`, "not both"},
		"bad secret":  {`{"name":"x","host":"a.com","header":"h","secret":"Bad Name"}`, "invalid secret name"},
		"bad format":  {`{"name":"x","host":"a.com","header":"h","valueEnv":"V","format":"Bearer"}`, "exactly one %s"},
		"duplicate":   {`{"name":"x","host":"a.com","header":"h","valueEnv":"V"},{"name":"x","host":"b.com","header":"h","valueEnv":"V"}`, "defined twice"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfigJSON(t, `{"credentials":[`+tc.rule+`]}`)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
