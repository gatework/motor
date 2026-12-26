include standard.mk

DC ?= docker compose -f ../go-admin/docker-compose.dev.yml -f ../go-admin/docker-compose.account.yml

.PHONY: build run-dev test-db

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/motor ./cmd/motor

# test-db runs the integration tests against MOTOR_TEST_DATABASE_URL.
test-db:
	$(GO) test -race -count=1 ./...

# Check unreleased sibling modules together without changing the release graph.
# archcheck needs a single main module to resolve its relative package rules.
.PHONY: check-workspace build-workspace
check-workspace build-workspace:
	@set -eu; work=$$(mktemp -d); trap 'rm -f "$$work/go.work" "$$work/go.work.sum"; rmdir "$$work"' EXIT; \
	(cd "$$work" && $(GO) work init "$(CURDIR)" "$(CURDIR)/../fabric" "$(CURDIR)/../go-netdisco" "$(CURDIR)/../go-zabbix"); \
	$(MAKE) --no-print-directory GOWORK="$$work/go.work" ARCHCHECK='env GOWORK=off $(ARCHCHECK)' $(@:-workspace=)
