# The image is built by GitHub on every push (.github/workflows/image.yml);
# image builds it here too, to try it.
GO ?= go
IMAGE ?= ghcr.io/svanichkin/say-relay
TAG ?= latest

.PHONY: test image
test:
	$(GO) test -tags nobignum ./...

image:
	docker build --platform linux/amd64 -t $(IMAGE):$(TAG) .
