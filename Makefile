# Works with GNU make on Linux/macOS and on Windows (cmd or Git Bash).
VENV ?= .venv
IMAGE ?= egavd
CONFIG ?= configs/default.yaml
SPLIT ?= val
# Raw dataset root (outside the repo; see docs/DECISIONS.md).
RAW ?= $(or $(EGAVD_RAW_DIR),$(CURDIR)/data/raw)

# Stop Git Bash (MSYS) from rewriting container paths like /work into Windows paths.
export MSYS_NO_PATHCONV := 1

ifeq ($(OS),Windows_NT)
  PY ?= python
  VPY := "$(VENV)/Scripts/python.exe"
else
  PY ?= python3.11
  VPY := $(VENV)/bin/python
endif

.PHONY: setup docker test test-integration lint eval ingest prefill

setup:
	$(PY) -m venv $(VENV)
	$(VPY) -m pip install -U pip
	$(VPY) -m pip install -e ".[dev]"
ifeq ($(OS),Windows_NT)
	# Windows Application Control can block mypy's compiled (mypyc) DLLs; use the pure-Python build.
	$(VPY) -m pip install --force-reinstall --no-deps --no-binary mypy mypy
endif

docker:
	docker build -t $(IMAGE) .

test:
	$(VPY) -m pytest

test-integration:
	docker run --rm -v "$(CURDIR):/work" -w /work $(IMAGE) python -m pytest -p no:cacheprovider -m integration

lint:
	$(VPY) -m ruff check egavd tests scripts
	$(VPY) -m mypy egavd

eval:
	$(VPY) -m egavd eval --config $(CONFIG) --split $(SPLIT)

# APKs are untrusted: hash, copy and parse their manifests only inside the analysis image.
ingest:
	docker run --rm -v "$(CURDIR):/work" -v "$(RAW):/raw:ro" -w /work $(IMAGE) python scripts/ingest.py --raw-dir /raw

# Draft Ghera labels for human review (parses APKs, so it runs in the image).
prefill:
	docker run --rm -v "$(CURDIR):/work" -v "$(RAW):/raw:ro" -w /work $(IMAGE) python scripts/prefill_labels.py --raw-dir /raw
