VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin/ceci

.PHONY: all web build test run dev clean dist cecipack release snapshot

all: web build

web:            ## build the Svelte app into internal/webui/dist
	cd web && npm ci && npm run build

build:          ## build the single binary (embeds whatever is in internal/webui/dist)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/ceci

test:
	go vet ./... && go test ./...
	cd web && npx svelte-check --tsconfig ./tsconfig.json

run: build      ## run with ./ceci.yaml (create it with `bin/ceci init`)
	$(BIN) serve

dev:            ## UI hot reload: run `make run` in another terminal first
	cd web && npm run dev

dist: web       ## cross-compile release binaries into dist/
	@mkdir -p dist
	for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
	  os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ceci_$${os}_$${arch}$$ext ./cmd/ceci; \
	done
	cd dist && sha256sum ceci_* > SHA256SUMS

cecipack:       ## build the release wizard (bin/cecipack)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/cecipack ./cmd/cecipack

release: cecipack  ## start the release wizard: builds the web app when needed, makes release/CECI.zip or .tar.gz
	bin/cecipack

snapshot:       ## a full local release with GoReleaser, nothing published (dist/)
	goreleaser release --snapshot --clean --skip=docker

clean:
	rm -rf bin dist release
