.PHONY: test build app clean

test:
	go vet ./...
	go test ./...

build:
	go build -o dist/warden ./cmd/warden

app:
	scripts/build-app.sh dev

clean:
	rm -rf dist app/.build
