VERSION ?= $(shell git describe --tags --always)
COMMIT := $(shell git rev-parse HEAD)
PREFIX ?= /usr/local
SYSTEMD_UNIT_DIR ?= /etc/systemd/system
SERVICE_NAME ?= scribe.service
BINARY ?= bin/scribe
DROPIN ?=
STAGE_DIR ?=
ROOT ?= /
ROLLBACK_DIR ?=
EXPECTED_VERSION ?=
EXPECTED_COMMIT ?=
HEALTH_CHECK_CMD ?=
LDFLAGS = -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X github.com/SiriusScan/scribe.BuildVersion=$(VERSION) -X github.com/SiriusScan/scribe.BuildCommit=$(COMMIT)

.PHONY: build test acceptance compat check
build:
	mkdir -p "$(dir $(BINARY))"
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o "$(BINARY)" ./cmd/scribe
test:
	go test -race ./...
acceptance:
	cd examples/external && go test -race ./... && go vet ./...
compat:
	go run ./cmd/scribe-compat --manifest compat/manifest.json --snapshot compat/report.json
check: test acceptance cross-compile
	go vet ./...
	CGO_ENABLED=0 go build -o /tmp/scribe-check ./cmd/scribe

.PHONY: install
# CLI-only install; never touches systemd or restarts an active service.
install: build
	sh scripts/deploy-service.sh install-bin \
		--destdir "$(DESTDIR)" \
		--prefix "$(PREFIX)" \
		--binary "$(BINARY)"

.PHONY: stage validate-service activate-service rollback-service install-service restart-service smoke-http
# Stage binary and compatible unit (+ optional DROPIN) under DESTDIR without calling systemctl.
stage:
	sh scripts/deploy-service.sh stage \
		--destdir "$(DESTDIR)" \
		--prefix "$(PREFIX)" \
		--unit-dir "$(SYSTEMD_UNIT_DIR)" \
		--service "$(SERVICE_NAME)" \
		--binary "$(BINARY)" \
		$(if $(DROPIN),--dropin "$(DROPIN)") \
		$(if $(EXPECTED_VERSION),--expected-version "$(EXPECTED_VERSION)") \
		$(if $(EXPECTED_COMMIT),--expected-commit "$(EXPECTED_COMMIT)")

# Validate a staged root (DESTDIR=...) or live installation (ROOT=/).
validate-service:
	sh scripts/deploy-service.sh validate \
		--root "$(if $(DESTDIR),$(DESTDIR),$(ROOT))" \
		--prefix "$(PREFIX)" \
		--unit-dir "$(SYSTEMD_UNIT_DIR)" \
		--service "$(SERVICE_NAME)" \
		$(if $(DESTDIR),,--check-host) \
		$(if $(EXPECTED_VERSION),--expected-version "$(EXPECTED_VERSION)") \
		$(if $(EXPECTED_COMMIT),--expected-commit "$(EXPECTED_COMMIT)")

# Validate, snapshot previous deployment, atomically swap, reload/restart once, and rollback on failure.
activate-service:
	sh scripts/deploy-service.sh activate \
		$(if $(STAGE_DIR),--stage-dir "$(STAGE_DIR)",--binary "$(BINARY)") \
		--prefix "$(PREFIX)" \
		--unit-dir "$(SYSTEMD_UNIT_DIR)" \
		--service "$(SERVICE_NAME)" \
		--root "$(ROOT)" \
		$(if $(DROPIN),--dropin "$(DROPIN)") \
		$(if $(ROLLBACK_DIR),--rollback-dir "$(ROLLBACK_DIR)") \
		$(if $(EXPECTED_VERSION),--expected-version "$(EXPECTED_VERSION)") \
		$(if $(EXPECTED_COMMIT),--expected-commit "$(EXPECTED_COMMIT)") \
		$(if $(HEALTH_CHECK_CMD),--health-check "$(HEALTH_CHECK_CMD)")

# Explicitly restore the preserved previous deployment and restart once.
rollback-service:
	sh scripts/deploy-service.sh rollback \
		--prefix "$(PREFIX)" \
		--unit-dir "$(SYSTEMD_UNIT_DIR)" \
		--service "$(SERVICE_NAME)" \
		--root "$(ROOT)" \
		$(if $(ROLLBACK_DIR),--rollback-dir "$(ROLLBACK_DIR)") \
		$(if $(HEALTH_CHECK_CMD),--health-check "$(HEALTH_CHECK_CMD)")

# Composed system deployment: build -> isolated stage (no systemctl) -> reversible single-restart activation.
install-service: build
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(MAKE) --no-print-directory stage DESTDIR="$$tmp" PREFIX="$(PREFIX)" SYSTEMD_UNIT_DIR="$(SYSTEMD_UNIT_DIR)" SERVICE_NAME="$(SERVICE_NAME)" BINARY="$(BINARY)" DROPIN="$(DROPIN)" EXPECTED_VERSION="$(VERSION)" EXPECTED_COMMIT="$(COMMIT)"; \
	$(MAKE) --no-print-directory activate-service STAGE_DIR="$$tmp" PREFIX="$(PREFIX)" SYSTEMD_UNIT_DIR="$(SYSTEMD_UNIT_DIR)" SERVICE_NAME="$(SERVICE_NAME)" ROOT="$(ROOT)" ROLLBACK_DIR="$(ROLLBACK_DIR)" EXPECTED_VERSION="$(VERSION)" EXPECTED_COMMIT="$(COMMIT)" HEALTH_CHECK_CMD="$(HEALTH_CHECK_CMD)"

restart-service:
	systemctl restart "$(SERVICE_NAME)"
smoke-http:
	python3 scripts/smoke-http.py

.PHONY: cross-compile
cross-compile:
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	for platform in windows darwin; do \
		CGO_ENABLED=0 GOOS=$$platform GOARCH=amd64 go build -o "$$tmp/scribe-$$platform" ./cmd/scribe; \
	done


.PHONY: acceptance-local
# Controlled local sockets and SDK fixtures. Set PINGPP_REPO to include the
# separate checkout's live emitter integration.
acceptance-local: acceptance
	go test -race -count=1 ./runtime/lua54 -run TestMarkerCorpus
	go test -race -count=1 . -run 'Test(CancellationPersistenceAcceptance|NestedMatcherSelection)$$'
	go test -race -count=1 -v . -run 'Test(PingppSelectionParallelHTTP|HTTPAndTLSProbeCache|DirectSDKProbeOption|SSHListenerAcceptance)$$'
	go test -race -count=1 ./cmd/scribe -run 'Test(PingppSelection|RealEmitterExecution)$$'

	go test -count=1 -v ./adapter/pingpp -run TestRealEmitter
	go test -race -count=1 ./adapter/pingpp -run 'TestRun(IdentitySelection|HTTPSSelection|ManyModules)Acceptance$$'

.PHONY: fuzz-long
# Sequential, finite race campaigns; suitable for a caller-owned schedule.
FUZZ_TIME ?= 5m
FUZZ_WORKERS ?= 2
fuzz-long:
	go test -race ./runtime/lua54 -run '^$$' -fuzz '^FuzzParallelPlanner$$' -fuzztime=$(FUZZ_TIME) -parallel=$(FUZZ_WORKERS)
	go test -race ./runtime/lua54 -run '^$$' -fuzz '^FuzzMixedFailures$$' -fuzztime=$(FUZZ_TIME) -parallel=$(FUZZ_WORKERS)
	go test -race ./adapter/pingpp -run '^$$' -fuzz '^FuzzReader$$' -fuzztime=$(FUZZ_TIME) -parallel=$(FUZZ_WORKERS)
