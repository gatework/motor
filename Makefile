include standard.mk

DC ?= docker compose -f ../go-admin/docker-compose.dev.yml -f ../go-admin/docker-compose.account.yml

.PHONY: build run-dev test-db

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/motor ./cmd/motor

# test-db runs the integration tests against MOTOR_TEST_DATABASE_URL.
test-db:
	$(GO) test -race -count=1 ./...
