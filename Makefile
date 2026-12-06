.PHONY: build test lint vuln format e2e results demo-gif clean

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

# Runs the client cases against the go-sdk MCP client. The dex run needs
# docker on Linux or a dex binary; see e2e/run.sh.
e2e: build
	./e2e/gosdk.sh

# Redraws docs/img/results-{light,dark}.svg from e2e/expect/. Run after
# changing an expect file; go test fails until the SVGs match.
results:
	go run ./e2e/matrix

# Re-renders demo/demo-dark.gif and demo/demo-light.gif for the README.
# Needs vhs v0.12.1; see demo/render.sh.
demo-gif:
	demo/render.sh

clean:
	go clean
	rm -f $(BINARY_NAME)
