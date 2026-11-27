package vault

import (
	"fmt"
	"net/http"
	"time"

	"github.com/tycheg/reasonr-engine/port"
	"github.com/tycheg/reasonr-engine/port/registry"
)

// The KMS registers as crypto.kms: { type: vault }; a binary gets it by
// linking the package (reasonrd does).
func init() { registry.RegisterKMS("vault", newKMS) }

// newKMS is Vault Transit: crypto.kms: { type: vault, address, key,
// token or token_env, mount (transit), namespace, timeout (10 s) }.
func newKMS(n *port.Node, _ registry.Deps) (port.KMS, error) {
	if err := n.Only("type", "address", "key", "token", "token_env", "mount", "namespace", "timeout"); err != nil {
		return nil, err
	}
	k := &KMS{}
	var err error
	if k.Address, err = n.String("address", ""); err != nil || k.Address == "" {
		return nil, fmt.Errorf("crypto.kms vault: set address")
	}
	if k.Key, err = n.String("key", ""); err != nil || k.Key == "" {
		return nil, fmt.Errorf("crypto.kms vault: set key — the Transit key name")
	}
	if k.Token, err = registry.Secret(n, "token"); err != nil {
		return nil, fmt.Errorf("crypto.kms vault: %w", err)
	}
	if k.Token == "" {
		return nil, fmt.Errorf("crypto.kms vault: set token or token_env")
	}
	if k.Mount, err = n.String("mount", "transit"); err != nil {
		return nil, err
	}
	if k.Namespace, err = n.String("namespace", ""); err != nil {
		return nil, err
	}
	timeout, err := n.Duration("timeout", 10*time.Second)
	if err != nil {
		return nil, err
	}
	k.Client = &http.Client{Timeout: timeout}
	return k, nil
}
