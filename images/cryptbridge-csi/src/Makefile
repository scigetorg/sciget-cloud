IMAGE ?= docker.io/webberhuang/cryptbridge-csi
VERSION ?= dev-$(shell git rev-parse --short HEAD 2>/dev/null || echo local)
BASE_CLASS ?= longhorn
KUBECONFIG ?= /home/webber/.kube/ipxe.yaml

.PHONY: build test lint image push chart device-test integration
build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags='-X github.com/cryptbridge-csi/cryptbridge-csi/internal/driver.Version=$(VERSION)' -o bin/cryptbridge ./cmd/cryptbridge
test:
	go test -race ./...
lint:
	go vet ./...
	test -z "$$(gofmt -l cmd internal)"
	helm lint charts/cryptbridge-csi
image:
	docker build --build-arg VERSION=$(VERSION) \
		--build-arg REVISION=$$(git rev-parse HEAD) -t $(IMAGE):$(VERSION) .
push: image
	docker push $(IMAGE):$(VERSION)
chart:
	mkdir -p dist
	helm lint charts/cryptbridge-csi
	helm package charts/cryptbridge-csi -d dist
device-test:
	CRYPTBRIDGE_DEVICE_TEST=1 go test -v ./internal/driver -run TestDevice
integration:
	python3 tests/integration.py --kubeconfig $(KUBECONFIG) --base-class $(BASE_CLASS)
