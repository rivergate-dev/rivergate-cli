.PHONY: build test lint

VERSION ?= dev

build:
	mkdir -p bin
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/rivergate ./cmd/rivergate

test:
	go test ./...

lint:
	go vet ./...
