PY ?= python3.11
VENV ?= .venv
BIN := $(VENV)/bin
IMAGE ?= egavd
CONFIG ?= configs/default.yaml
SPLIT ?= val

.PHONY: setup docker test test-integration lint eval

setup:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install -U pip
	$(BIN)/pip install -e ".[dev]"

docker:
	docker build -t $(IMAGE) .

test:
	$(BIN)/pytest

test-integration:
	docker run --rm -v $(PWD):/work -w /work $(IMAGE) pytest -m integration

lint:
	$(BIN)/ruff check egavd tests
	$(BIN)/mypy egavd

eval:
	@if [ "$(SPLIT)" = "test" ]; then echo "Running on FROZEN test split"; fi
	$(BIN)/egavd eval --config $(CONFIG) --split $(SPLIT)
