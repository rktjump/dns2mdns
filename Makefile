# creates static binaries
CC := CGO_ENABLED=0 go build -ldflags "-w -s" -trimpath -a -installsuffix cgo

SOURCES := $(shell find . -type f -name '*.go')
BIN := dns2mdns

.PHONY: all
all: $(BIN)

update-deps: go.mod
	GOPROXY=direct go get -u ./...
	go mod tidy

deps: go.mod
	GOPROXY=direct go mod download

.PHONY: docker
docker: Dockerfile
	docker build .

$(BIN): $(SOURCES) go.mod go.sum
	$(CC) -o $@ 

.PHONY: check
check: | check1 check2

check1:
	golangci-lint run

check2:
	staticcheck -f stylish -checks all ./...

.PHONY: clean
clean:
	rm $(BIN) || true

.PHONY: fmt
fmt:
	gofmt -s -w -l .