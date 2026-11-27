GO ?= go
# The settings tests always run; the KMS tests run on a live Vault in
# development mode when REASONR_TEST_VAULT is set: make vault-up, then
# REASONR_TEST_VAULT=http://localhost:18200 make test (the token is root).

.PHONY: all check fmt-check vet lint test test-race vault-up vault-down

all: check

check: fmt-check vet lint test

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

lint:
	staticcheck ./...

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vault-up:
	docker run -d --name reasonr-vault -p 18200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root -e SKIP_SETCAP=true hashicorp/vault:1.17 server -dev
	until curl -sf http://localhost:18200/v1/sys/health >/dev/null; do sleep 1; done

vault-down:
	docker rm -f reasonr-vault
