GO ?= go
PYTHON ?= python3
export GOTOOLCHAIN := local

.PHONY: help build fmt fmt-check repo-check vet test test-python check release-check license-check

help:
	@printf '%s\n' 'make build       Build work/bin/workflow (does not start a service)' 'make check       Formatting, repository checks, vet, race tests and Python setup tests' 'make test        Go race tests; enables local compiler/sandbox tests where supported' 'make release-check  Isolated baseline/candidate/rollback smoke test' 'make license-check  Verify dependency versions and retained license bytes' 'make fmt         Format tracked Go source' 'GO=/path/to/go and PYTHON=/path/to/python3 override the toolchain'

build:
	@mkdir -p work/bin
	"$(GO)" build -trimpath -o work/bin/workflow ./cmd/workflow

fmt:
	git ls-files -z '*.go' | xargs -0 "$(shell "$(GO)" env GOROOT)/bin/gofmt" -w

fmt-check:
	@files="$$(git ls-files -z '*.go' | xargs -0 "$(shell "$(GO)" env GOROOT)/bin/gofmt" -l)"; \
	if [ -n "$$files" ]; then printf '%s\n' "$$files"; exit 1; fi

repo-check:
	"$(PYTHON)" scripts/check_repository.py

vet:
	"$(GO)" vet ./...

test:
	WORKFLOW_TEST_GO="$$(command -v "$(GO)")" "$(GO)" test -race -p 1 -timeout 15m ./...

test-python:
	WORKFLOW_TEST_GO="$(GO)" "$(PYTHON)" -m unittest discover -s scripts/tests -v

check: fmt-check repo-check license-check vet test test-python

release-check:
	GO="$(GO)" PYTHON="$(PYTHON)" bash scripts/check_release.sh

license-check:
	GO="$(GO)" "$(PYTHON)" scripts/check_licenses.py
