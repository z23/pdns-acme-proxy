BIN := pdns-acme-proxy
PKG := ./...

.PHONY: build test lint vet tidy clean acceptance

build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/$(BIN) ./cmd/pdns-acme-proxy

test:
	go test $(PKG) -race

vet:
	go vet $(PKG)

lint:
	golangci-lint run

tidy:
	go mod tidy

clean:
	rm -rf bin

acceptance:
	./examples/acceptance/run.sh
