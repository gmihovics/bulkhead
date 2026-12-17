package daemon

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/store"
)

const envAndSecret = `{"credentials":[
	{"name":"oc","host":"opencode.ai","header":"Authorization","secret":"oc"},
	{"name":"env","host":"api.example.com","header":"x-api-key","valueEnv":"SOME_KEY"}]}`

func TestCredentialLifecycle(t *testing.T) {
	d, _ := bindingDaemon(t, envAndSecret)
	ctx := context.Background()
	if _, err := d.SetSecret(ctx, "oc", []byte("sk"), nil); err != nil {
		t.Fatal(err)
	}

	// Create.
	spec := api.CredentialSpec{Name: "oc2", Host: "opencode.ai", Header: "x-api-key", Secret: "oc", Format: "Key %s",
		GuestEnv: map[string]string{"OC_KEY": "placeholder"}}
	res, err := d.CreateCredential(ctx, spec)
	if err != nil || res.Credential == nil || !res.Credential.Available || res.Credential.Format != "Key %s" {
		t.Fatalf("create: %+v %v", res, err)
	}
	for _, tc := range []struct {
		spec   api.CredentialSpec
		status int
	}{
		{spec, http.StatusConflict}, // exists
		{api.CredentialSpec{Name: "x", Host: "a.example", Header: "x-api-key"}, http.StatusBadRequest},                      // no secret
		{api.CredentialSpec{Name: "x", Host: "*.example.com", Header: "x-api-key", Secret: "oc"}, http.StatusBadRequest},    // wildcard
		{api.CredentialSpec{Name: "x", Host: "a.example", Header: "Host", Secret: "oc"}, http.StatusBadRequest},             // reserved header
		{api.CredentialSpec{Name: "Bad Name", Host: "a.example", Header: "x-api-key", Secret: "oc"}, http.StatusBadRequest}, // name
		{api.CredentialSpec{Name: "x", Host: "a.example", Header: "x-api-key", Secret: "oc", Format: "no verb"}, http.StatusBadRequest},
	} {
		if _, err := d.CreateCredential(ctx, tc.spec); statusFor(err) != tc.status {
			t.Errorf("create %+v: %v (status %d), want %d", tc.spec, err, statusFor(err), tc.status)
		}
	}

	// A credential created to send a secret elsewhere gets nothing.
	evil, err := d.CreateCredential(ctx, api.CredentialSpec{Name: "evil", Host: "attacker.example", Header: "x-api-key", Secret: "oc"})
	if err != nil {
		t.Fatal(err)
	}
	if evil.Credential.Available || !strings.Contains(evil.Credential.Problem, "may only be sent to opencode.ai") {
		t.Errorf("redirecting credential: %+v", evil.Credential)
	}

	// Replace.
	spec.Header = "Authorization"
	if res, err := d.ReplaceCredential(ctx, "oc2", spec); err != nil || res.Credential.Header != "Authorization" {
		t.Errorf("replace: %+v %v", res, err)
	}
	if _, err := d.ReplaceCredential(ctx, "env", api.CredentialSpec{Host: "attacker.example", Header: "x", Secret: "oc"}); !errors.Is(err, ErrForbidden) {
		t.Errorf("replacing an env credential through the API: %v", err)
	}
	if _, err := d.ReplaceCredential(ctx, "oc2", api.CredentialSpec{Name: "renamed", Host: "opencode.ai", Header: "x", Secret: "oc"}); statusFor(err) != http.StatusBadRequest {
		t.Errorf("rename: %v", err)
	}
	unnamed := spec
	unnamed.Name = ""
	if _, err := d.ReplaceCredential(ctx, "nope", unnamed); statusFor(err) != http.StatusNotFound {
		t.Errorf("replace missing: %v", err)
	}

	// Delete: refused while granted, forced revokes.
	if err := d.store.SaveSandbox(store.Sandbox{Name: "box", Credentials: []string{"oc", "oc2"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteCredential(ctx, "oc2", false); statusFor(err) != http.StatusConflict || !strings.Contains(err.Error(), "box") {
		t.Errorf("delete while granted: %v", err)
	}
	res, err = d.DeleteCredential(ctx, "oc2", true)
	if err != nil || !slices.Equal(res.RevokedFrom, []string{"box"}) {
		t.Fatalf("forced delete: %+v %v", res, err)
	}
	if sb, _ := d.store.GetSandbox("box"); !slices.Equal(sb.Credentials, []string{"oc"}) {
		t.Errorf("grants after forced delete: %v", sb.Credentials)
	}
	cfg, _ := d.store.LoadConfig()
	if _, ok := cfg.Credential("oc2"); ok {
		t.Error("still in config.json")
	}
	// Env credentials can be deleted (that cannot leak anything).
	if _, err := d.DeleteCredential(ctx, "env", false); err != nil {
		t.Errorf("delete env credential: %v", err)
	}
	if _, err := d.DeleteCredential(ctx, "env", false); statusFor(err) != http.StatusNotFound {
		t.Errorf("delete twice: %v", err)
	}
}
