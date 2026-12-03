.PHONY: build test lint vuln format e2e clean

BINARY_NAME=mustbreak

build:
	go build -o $(BINARY_NAME) .

test:
	go test -race -cover ./...

lint:
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

format:
	go fmt ./...
	go mod tidy

# Runs the cases against a real dex. Needs docker; see e2e/run.sh.
e2e: build
	./e2e/run.sh

clean:
	go clean
	rm -f $(BINARY_NAME)
