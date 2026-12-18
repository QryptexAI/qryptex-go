PKI ?= ../PKI

test:
	go vet ./...
	go test ./...

# Copy the API description from a PKI checkout.
spec:
	cp $(PKI)/implementation/backend/pki-platform/internal/api/openapi/certificates-api.yaml spec/openapi.yaml

.PHONY: test spec
