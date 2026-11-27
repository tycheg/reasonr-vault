# ReasonR Vault KMS

The personal data master key of the [ReasonR engine](https://github.com/tycheg/reasonr-engine) on HashiCorp Vault Transit (RFC §20): a Transit key that never leaves Vault wraps the tenant keys. Only `net/http`, no SDK. The adapter requires the contract of plugins alone (`reasonr-engine/port`).

The standard `reasonrd` distribution includes it. A server of your own imports the package:

```go
import _ "github.com/tycheg/reasonr-vault/src" // crypto.kms: { type: vault }
```

```yaml
crypto:
  kms: { type: vault, address: "https://vault:8200", key: reasonr, token_env: VAULT_TOKEN }  # mount (transit), namespace, timeout (10s)
```

## Contracts

Imports: `port` (`port.KMS`) and `port/registry` (`RegisterKMS`, `Secret`); tests: `port/porttest` (`RunKMS`).

## Layout

| Path | What is in it |
|---|---|
| `src/vault.go` | The Transit client: wrap and unwrap with the key context as associated data |
| `src/register.go` | The `crypto.kms: { type: vault }` factory |
| `docs` | The documentation |

## Documentation

- [Development and tests](docs/development.md)
