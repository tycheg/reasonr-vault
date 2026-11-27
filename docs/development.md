# Development and tests

```bash
go test ./...                                                     # the settings
docker run -d --name reasonr-vault -p 18200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root -e SKIP_SETCAP=true hashicorp/vault:1.17 server -dev
REASONR_TEST_VAULT=http://localhost:18200 go test ./...           # on a live Vault (the token is root)
```

`make check` runs gofmt, vet, staticcheck and the tests; `make vault-up` starts the Vault above. A release is a tag `vX.Y.Z`.
