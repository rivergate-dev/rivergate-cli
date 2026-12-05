.PHONY: build test lint

build:
	mkdir -p bin
	go build -trimpath -o bin/rivergate ./cmd/rivergate

test:
	go test ./...

lint:
	go vet ./...
