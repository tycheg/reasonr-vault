package vault

import (
	"strings"
	"testing"
	"time"

	"github.com/tycheg/reasonr-engine/port"
	"github.com/tycheg/reasonr-engine/port/registry"
)

func TestVaultKMS(t *testing.T) {
	f := newKMS
	d := registry.Deps{}
	t.Setenv("REASONR_TEST_VAULT_TOKEN", "s.token")
	n, _ := port.ParseNode([]byte("{ type: vault, address: http://vault:8200, key: reasonr, token_env: REASONR_TEST_VAULT_TOKEN, timeout: 2s }"))
	k, err := f(n, d)
	if err != nil {
		t.Fatal(err)
	}
	if v := k.(*KMS); v.Token != "s.token" || v.Mount != "transit" || v.Client.Timeout != 2*time.Second {
		t.Errorf("settings: %+v", v)
	}
	for src, want := range map[string]string{
		"{ type: vault, key: k, token: x }":                         "set address",
		"{ type: vault, address: http://v, token: x }":              "set key",
		"{ type: vault, address: http://v, key: k }":                "set token",
		"{ type: vault, address: http://v, key: k, token_env: NO }": "the environment variable NO is empty",
		"{ type: vault, address: http://v, key: k, tokens: x }":     "unknown key",
	} {
		n, _ := port.ParseNode([]byte(src))
		if _, err := f(n, d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", src, err, want)
		}
	}
}
