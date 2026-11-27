package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/tycheg/reasonr-engine/port"
	"github.com/tycheg/reasonr-engine/port/porttest"
)

// Tests on a live Vault: the address is REASONR_TEST_VAULT (make vault-up),
// the token is REASONR_TEST_VAULT_TOKEN or root (dev mode).
func testKMS(t *testing.T) *KMS {
	t.Helper()
	addr := os.Getenv("REASONR_TEST_VAULT")
	if addr == "" {
		t.Skip("REASONR_TEST_VAULT is not set")
	}
	token := os.Getenv("REASONR_TEST_VAULT_TOKEN")
	if token == "" {
		token = "root"
	}
	k := &KMS{Address: addr, Key: "reasonr-test", Token: token}
	// The Transit engine and the key: enabling and creating again is not an error.
	admin := func(path string, body any) {
		t.Helper()
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, addr+"/v1/"+path, bytes.NewReader(data))
		req.Header.Set("X-Vault-Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: HTTP %d", path, resp.StatusCode)
		}
	}
	admin("sys/mounts/transit", map[string]string{"type": "transit"})
	admin("transit/keys/reasonr-test", map[string]string{"type": "aes256-gcm96"})
	return k
}

func TestWrap(t *testing.T) {
	k := testKMS(t)
	ctx := context.Background()
	plain := make([]byte, 32)
	_, _ = rand.Read(plain)
	w, err := k.Wrap(ctx, "reasonr/tenant/t1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(w), "vault:v") || bytes.Contains(w, plain) {
		t.Fatalf("wrapped key: %q", w)
	}
	got, err := k.Unwrap(ctx, "reasonr/tenant/t1", w)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := k.Unwrap(ctx, "reasonr/tenant/t2", w); err == nil {
		t.Fatal("the key was unwrapped with another context")
	}
	bad := &KMS{Address: k.Address, Key: k.Key, Token: "wrong"}
	if _, err := bad.Wrap(ctx, "reasonr/tenant/t1", plain); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("wrong token: %v", err)
	}
}

// TestConformance: the KMS suite of the contract (port/porttest).
func TestConformance(t *testing.T) {
	porttest.RunKMS(t, func(t *testing.T) port.KMS { return testKMS(t) })
}
