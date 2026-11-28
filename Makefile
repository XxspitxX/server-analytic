# server-analytic — Makefile
# Ejecute `make` para abrir el menú interactivo, o `make help` para ver los objetivos.

SHELL        := /bin/sh
GO           ?= go
VERSION      ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT       ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
SA_DB_PUBKEY ?= $(shell cat keys/sa-db.pub 2>/dev/null | tail -1)
SA_DB_KEY    ?= keys/sa-db.key
# Auth-Key opcional de abuse.ch (MalwareBazaar). Úsala con `make package ABUSECH_KEY=xxxx`
# o exportando ABUSECH_AUTH_KEY. Vacía = esa fuente puede quedar indisponible (gratis en https://auth.abuse.ch/).
ABUSECH_KEY  ?= $(ABUSECH_AUTH_KEY)
SA_SIGN_KEY  ?=
SA_SIGN_PUBKEY ?=
RUNTIME      ?= docker
KEV_JSON     ?= $(CURDIR)/server-analytic-data/vulndb/active/kev.json
OUT_DIR      ?= server-analytic-out
FORMATS      ?= html,md
INPUT        ?=
DIR          ?=
ARGS         ?=
BIN_DIR      := bin
DIST_DIR     := dist

LDFLAGS := -s -w -buildid= \
	-X server-analytic/internal/cli.version=$(VERSION) \
	-X server-analytic/internal/cli.commit=$(COMMIT) \
	-X server-analytic/internal/console.version=$(VERSION) \
	-X 'server-analytic/internal/vulndb.trustedPubKey=$(SA_DB_PUBKEY)'
GOBUILD := CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)"

# Matriz de build-all (contracts/makefile.md).
TARGETS := linux/amd64 linux/arm64 linux/386 linux/arm/7 linux/arm/6 windows/amd64 windows/arm64 windows/386 darwin/amd64 darwin/arm64

.DEFAULT_GOAL := menu
.PHONY: menu help tools build build-all test test-integration lint vuln-check verify-nonet \
	validate scan report guide fleet db-build db-refresh db-update db-sources dist release clean paquete package analyze fix console

DB_SOURCES      ?= all
DB_MAX_AGE_DAYS ?= 7
export GO VERSION RUNTIME DB_SOURCES DB_MAX_AGE_DAYS OUT_DIR ARGS

package: ## Build the signed, validated server package (one step: keys, database, validation, binaries, zip)
	@sh scripts/package.sh

analyze: ## Scan this machine (build + database + scan + summary)
	@sh scripts/analyze.sh

fix: ## Open the fix plan for this machine (apply fixes one at a time)
	@FIX_ID="$(FIX_ID)" sh scripts/fix.sh

paquete: package ## Alias of package

console: build ## Abre la consola de análisis local (sin sudo; pide sudo solo para leer los reportes)
	$(BIN_DIR)/server-analytic console --output-dir $(OUT_DIR) $(ARGS)

menu: ## Menú interactivo
	@MAKE="$(MAKE)" sh scripts/menu.sh

help: ## Lista de objetivos disponibles
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  %-18s %s\n", $$1, $$2}'
	@echo; echo "Main menu: make  (1 = package, 2 = analyze). Fixes are manual: make fix"

tools: ## Install validation and packaging tools
	$(GO) install honnef.co/go/tools/cmd/staticcheck@latest
	$(GO) install golang.org/x/vuln/cmd/govulncheck@latest
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	$(GO) install github.com/securego/gosec/v2/cmd/gosec@latest
	$(GO) install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest

build: ## Compila para este equipo (bin/)
	@mkdir -p $(BIN_DIR)
	$(GOBUILD) -o $(BIN_DIR)/server-analytic ./cmd/server-analytic
	$(GOBUILD) -o $(BIN_DIR)/server-analytic-db ./cmd/server-analytic-db
	$(GOBUILD) -o $(BIN_DIR)/server-analytic-console ./cmd/server-analytic-console
	@[ -n "$(SA_DB_PUBKEY)" ] || echo "AVISO: sin SA_DB_PUBKEY (keys/sa-db.pub): el binario no podrá importar bases. Genere llaves con: bin/server-analytic-db keygen --out keys/sa-db"

build-all: ## Compila para todas las plataformas (dist/bin + SHA256SUMS)
	@mkdir -p $(DIST_DIR)/bin
	@set -e; for t in $(TARGETS); do \
		os=$${t%%/*}; rest=$${t#*/}; arch=$${rest%%/*}; arm=""; suffix=$$arch; \
		case "$$rest" in arm/*) arm=$${rest#arm/}; [ "$$arm" = 6 ] && suffix=armv6 || suffix=arm;; esac; \
		ext=""; [ "$$os" = windows ] && ext=".exe"; \
		out=$(DIST_DIR)/bin/server-analytic_$${os}_$${suffix}$$ext; \
		echo "  → $$out"; \
		GOOS=$$os GOARCH=$$arch GOARM=$$arm $(GOBUILD) -o $$out ./cmd/server-analytic; \
		cout=$(DIST_DIR)/bin/server-analytic-console_$${os}_$${suffix}$$ext; \
		echo "  → $$cout"; \
		GOOS=$$os GOARCH=$$arch GOARM=$$arm $(GOBUILD) -o $$cout ./cmd/server-analytic-console; \
	done
	@cd $(DIST_DIR)/bin && (sha256sum server-analytic_* server-analytic-console_* 2>/dev/null || shasum -a 256 server-analytic_* server-analytic-console_*) > SHA256SUMS
	@echo "Listo: $(DIST_DIR)/bin (verifique con: cd $(DIST_DIR)/bin && sha256sum -c SHA256SUMS)"

test: ## Ejecuta las pruebas unitarias y de esquema
	$(GO) test ./...

test-integration: ## Pruebas de integración en contenedores (RUNTIME=docker|podman)
	RUNTIME=$(RUNTIME) $(GO) test -tags integration -count=1 -timeout 30m ./tests/...

lint: ## go vet + outfscheck + staticcheck/golangci-lint (si están instalados)
	$(GO) vet ./...
	$(GO) run ./internal/tools/outfscheck/cmd/outfscheck ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; \
	elif [ "$(LINT_STRICT)" = 1 ]; then echo "staticcheck not installed (make tools)"; exit 1; \
	else echo "staticcheck no instalado (make tools)"; fi
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; \
	elif [ "$(LINT_STRICT)" = 1 ]; then echo "golangci-lint not installed (make tools)"; exit 1; \
	else echo "golangci-lint no instalado (make tools)"; fi

vuln-check: ## Busca vulnerabilidades conocidas en el código y dependencias
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck no instalado (make tools)"; exit 1; }
	govulncheck ./...

verify-nonet: ## Verifica que el escáner no contenga código de red (imports + strace)
	$(GO) test ./tests/nonet/ -count=1
	@if command -v strace >/dev/null 2>&1 && command -v unshare >/dev/null 2>&1; then \
		$(GO) test -tags integration ./tests/nonet/ -run TestNoNetworkSyscalls -count=1 -v; \
	else echo "strace/unshare no disponibles: se omite la verificación en ejecución"; fi

validate: ## Validación completa: test → lint → vuln-check → verify-nonet
	$(MAKE) test
	$(MAKE) lint
	$(MAKE) vuln-check
	$(MAKE) verify-nonet

scan: build ## Analiza este equipo (ARGS="--skip malware" etc.); propaga el código 0-4
	$(BIN_DIR)/server-analytic scan --output-dir $(OUT_DIR) $(ARGS)

report: build ## Regenera reportes desde un report.json (INPUT=…, FORMATS=html,md)
	@in="$(INPUT)"; if [ -z "$$in" ]; then in=$$(ls -t $(OUT_DIR)/*/report.json 2>/dev/null | head -1); fi; \
	if [ -z "$$in" ]; then echo "No hay reportes: ejecute primero make scan o indique INPUT=…"; exit 1; fi; \
	$(BIN_DIR)/server-analytic report --input "$$in" --formats $(FORMATS)

guide: build ## Abre el modo guiado de remediación
	$(BIN_DIR)/server-analytic guide --output-dir $(OUT_DIR)

fleet: build ## Consolida reportes de flota (DIR=carpeta con los reportes)
	@[ -n "$(DIR)" ] || { echo "Indique la carpeta: make fleet DIR=./reportes"; exit 1; }
	$(BIN_DIR)/server-analytic fleet "$(DIR)" --output $(OUT_DIR)/fleet

db-build: build ## Construye y firma la base de vulnerabilidades (requiere internet; SA_DB_KEY; ABUSECH_KEY opcional)
	@mkdir -p $(DIST_DIR)/db
	$(BIN_DIR)/server-analytic-db build --out $(DIST_DIR)/db/latest.sadb --key $(SA_DB_KEY) --abusech-key "$(ABUSECH_KEY)"

db-refresh: db-build ## Refresca la base de reglas en el build (alias de db-build; programable regularmente)

db-sources: build ## Lista las fuentes de reglas y cuáles están habilitadas (no descarga nada)
	$(BIN_DIR)/server-analytic-db sources --sources "$(DB_SOURCES)"

db-update: build ## Actualiza la base de ESTE equipo con la base creada en dist/db/latest.sadb (o DB=ruta); verifica firma e instala atómicamente
	@db="$(DB)"; [ -n "$$db" ] || db="$(DIST_DIR)/db/latest.sadb"; \
	[ -f "$$db" ] || { echo "No hay base en $$db. Cree una primero (opción 4: Refresh rules database) o indique DB=ruta."; exit 1; }; \
	echo "Instalando base: $$db"; \
	$(BIN_DIR)/server-analytic db import "$$db"

dist: build-all ## Arma el paquete de distribución (binarios + base + checksums + guía)
	@mkdir -p $(DIST_DIR)/package
	@cp $(DIST_DIR)/bin/server-analytic* $(DIST_DIR)/package/ 2>/dev/null || true
	@cp $(DIST_DIR)/bin/SHA256SUMS* $(DIST_DIR)/package/
	@if [ -f $(DIST_DIR)/db/latest.sadb ]; then cp $(DIST_DIR)/db/latest.sadb $(DIST_DIR)/package/; else echo "AVISO: no hay base de vulnerabilidades (make db-build)"; fi
	@[ -f docs/USO.md ] && cp docs/USO.md $(DIST_DIR)/package/README-uso.md || true
	@echo "Paquete listo en $(DIST_DIR)/package"

release: ## Release firmado con GoReleaser (exige validate)
	$(MAKE) validate
	@command -v goreleaser >/dev/null 2>&1 || { echo "goreleaser no instalado"; exit 1; }
	SA_SIGN_KEY=$(SA_SIGN_KEY) SA_DB_PUBKEY='$(SA_DB_PUBKEY)' goreleaser release --clean
	@if [ -n "$(SA_SIGN_PUBKEY)" ]; then minisign -Vm $(DIST_DIR)/checksums.txt -P $(SA_SIGN_PUBKEY); fi
	@cd $(DIST_DIR) && sha256sum -c checksums.txt

clean: ## Borra artefactos de compilación
	rm -rf $(BIN_DIR) $(DIST_DIR) coverage.*
