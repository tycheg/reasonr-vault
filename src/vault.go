// Package vault is a KMS of the personal data master key on HashiCorp
// Vault Transit (RFC §20): a Transit key that never leaves Vault wraps the
// tenant keys. Only net/http, no SDK.
package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tycheg/reasonr-engine/port"
)

// KMS wraps tenant keys with a Transit key (port.KMS). The key context is
// the associated_data of an AES-256-GCM ciphertext: Vault does not unwrap
// the key with another context. The Transit key is of type aes256-gcm96
// (the default).
type KMS struct {
	Address   string // https://vault:8200
	Mount     string // the Transit engine path; "" — transit
	Key       string // the Transit key name
	Token     string
	Namespace string // Vault Enterprise; "" — no namespace
	Client    *http.Client
}

var _ port.KMS = (*KMS)(nil)

// Wrap wraps a key (port.KMS): the Vault ciphertext "vault:vN:…".
func (k *KMS) Wrap(ctx context.Context, keyContext string, plain []byte) ([]byte, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	err := k.call(ctx, "encrypt", map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(plain), "associated_data": base64.StdEncoding.EncodeToString([]byte(keyContext)),
	}, &out)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(out.Ciphertext, "vault:") {
		return nil, fmt.Errorf("vault: encrypt: unexpected response")
	}
	return []byte(out.Ciphertext), nil
}

// Unwrap unwraps a key (port.KMS).
func (k *KMS) Unwrap(ctx context.Context, keyContext string, wrapped []byte) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	err := k.call(ctx, "decrypt", map[string]string{
		"ciphertext": string(wrapped), "associated_data": base64.StdEncoding.EncodeToString([]byte(keyContext)),
	}, &out)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

// call runs the Transit operation op on the key and decodes the data of
// the response into out.
func (k *KMS) call(ctx context.Context, op string, body, out any) error {
	mount := k.Mount
	if mount == "" {
		mount = "transit"
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	target := strings.TrimRight(k.Address, "/") + "/v1/" + strings.Trim(mount, "/") + "/" + op + "/" + url.PathEscape(k.Key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", k.Token)
	if k.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", k.Namespace)
	}
	client := k.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("vault: %s: %w", op, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("vault: %s: %w", op, err)
	}
	var r struct {
		Data   json.RawMessage `json:"data"`
		Errors []string        `json:"errors"`
	}
	if err := json.Unmarshal(raw, &r); err != nil && resp.StatusCode/100 == 2 {
		return fmt.Errorf("vault: %s: the response is not JSON: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("vault: %s: HTTP %d: %s", op, resp.StatusCode, strings.Join(r.Errors, "; "))
	}
	return json.Unmarshal(r.Data, out)
}
