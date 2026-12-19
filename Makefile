VERSION ?= v2.0.0

.PHONY: test build app clean

test:
	go vet ./...
	go test ./...

build:
	go build -ldflags "-s -w -X main.version=$(VERSION)" -o dist/warden ./cmd/warden

app:
	scripts/build-app.sh $(VERSION)

clean:
	rm -rf dist app/.build
